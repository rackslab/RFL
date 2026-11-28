# Copyright (c) 2023 Rackslab
#
# This file is part of RFL.
#
# SPDX-License-Identifier: LGPL-3.0-or-later

import logging
import os
from pathlib import Path
from typing import List, Optional, Tuple

try:
    import ldap
    import ldap.filter
    from ldap.controls import SimplePagedResultsControl
except ImportError as err:
    raise ImportError("python-ldap is required for RFL LDAP Authentication") from err

from .errors import LDAPAuthenticationError
from .user import AuthenticatedUser

logger = logging.getLogger(__name__)

INVALID_CREDENTIALS_MESSAGE = "Invalid user or password"
DEFAULT_PAGE_SIZE = 500


class LDAPAuthentifier:
    def __init__(
        self,
        uri,
        user_base: str,
        group_base: str,
        user_class: str = "posixAccount",
        user_name_attribute: str = "uid",
        user_fullname_attribute: str = "cn",
        user_primary_group_attribute: str = "gidNumber",
        group_name_attribute: str = "cn",
        group_object_classes: Optional[List[str]] = None,
        cacert: Optional[Path] = None,
        starttls: bool = False,
        bind_dn: Optional[str] = None,
        bind_password: Optional[str] = None,
        restricted_groups: Optional[List[str]] = None,
        lookup_user_dn: bool = False,
        lookup_as_user: Optional[bool] = True,
        trace_level: Optional[int] = None,
        page_size: int = DEFAULT_PAGE_SIZE,
    ):
        self.uri = uri
        self.cacert = cacert
        self.user_base = user_base
        self.user_class = user_class
        self.group_base = group_base
        self.user_name_attribute = user_name_attribute
        self.user_fullname_attribute = user_fullname_attribute
        self.user_primary_group_attribute = user_primary_group_attribute
        self.group_name_attribute = group_name_attribute
        if group_object_classes is None:
            # Standard RFC 2307 (aka. NIS) schema has group entries with posixGroup
            # structural class. RFC 2307 bis schema has group entries with generally at
            # least groupOfNames class.
            group_object_classes = ["posixGroup", "groupOfNames"]
        self.group_object_classes = group_object_classes
        self.starttls = starttls
        self.bind_dn = bind_dn
        self.bind_password = bind_password
        self.restricted_groups = restricted_groups
        self.lookup_user_dn = lookup_user_dn
        # The lookup_as_user attribute is a boolean to control which bind dn is used to
        # retrieve user information and user groups after successful authentication.
        #
        # When True (default), LDAP connection is kept after authentication to use user
        # permissions.
        #
        # When False, LDAP connection is closed, another LDAP connection is opened. This
        # connection is binded with service bind dn and password when defined. When not
        # defined, user information and groups are retrieved anonymously.
        #
        # When the lookup_as_user argument is not defined, it is enabled when either
        # bind dn or password are not defined, and disabled otherwise. When argument
        # value is True or False, this value is directly used.
        if lookup_as_user is None:
            if self.bind_dn is None or self.bind_password is None:
                self.lookup_as_user = True
            else:
                self.lookup_as_user = False
        else:
            self.lookup_as_user = lookup_as_user
        # trace_level is forwarded to ldap.initialize() to control python-ldap call
        # tracing. When omitted, RFL_AUTH_LDAP_TRACE_LEVEL is used when set and
        # non-empty. An invalid environment value is ignored with a warning. An
        # explicit argument overrides the environment variable. 0 disables tracing.
        self.trace_level = self._resolve_trace_level(trace_level)
        # Number of entries requested per page with LDAP Simple Paged Results control
        # (RFC 2696) when listing users.
        self.page_size = page_size

    @staticmethod
    def _resolve_trace_level(trace_level: Optional[int]) -> int:
        if trace_level is not None:
            return trace_level
        raw = os.environ.get("RFL_AUTH_LDAP_TRACE_LEVEL")
        if raw is None or raw == "":
            return 0
        try:
            return int(raw)
        except ValueError:
            logger.warning(
                "Ignoring invalid RFL_AUTH_LDAP_TRACE_LEVEL value %r",
                raw,
            )
            return 0

    def connection(self):
        connection = ldap.initialize(self.uri.geturl(), trace_level=self.trace_level)
        # SSL/TLS setup
        if self.uri.geturl().startswith("ldaps") or self.starttls:
            connection.protocol_version = ldap.VERSION3
            # Force server certificate validation
            connection.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_DEMAND)
            # For LDAPS and STARTTLS, libldap require the path to CA certificates to be
            # defined to authentication server certificate. If the cacert option is
            # defined, use it else use default system CA certificates defined in
            # OpenSSL library. Prefer the PEM bundle file (CAFILE) when available,
            # as modern distributions store trust anchors there rather than in a
            # hashed certificate directory (CADIR).
            if self.cacert is None:
                import ssl

                paths = ssl.get_default_verify_paths()
                if paths.openssl_cafile and os.path.isfile(paths.openssl_cafile):
                    logger.debug(
                        "Using default system OpenSSL CA certificate file %s to "
                        "authenticate server",
                        paths.openssl_cafile,
                    )
                    connection.set_option(
                        ldap.OPT_X_TLS_CACERTFILE,
                        paths.openssl_cafile,
                    )
                elif paths.openssl_capath and os.path.isdir(paths.openssl_capath):
                    logger.debug(
                        "Using default system OpenSSL CA certificate directory %s "
                        "to authenticate server",
                        paths.openssl_capath,
                    )
                    connection.set_option(
                        ldap.OPT_X_TLS_CACERTDIR,
                        paths.openssl_capath,
                    )
            else:
                logger.debug(
                    "Using CA certification %s to authenticate server", self.cacert
                )
                connection.set_option(ldap.OPT_X_TLS_CACERTFILE, str(self.cacert))
            # Force libldap to create a new SSL context
            try:
                connection.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
            except ValueError as err:
                raise LDAPAuthenticationError(
                    "LDAP connection option value error"
                ) from err
        if self.starttls:
            try:
                logger.debug("Using STARTTLS to initialize TLS connection")
                connection.start_tls_s()
            except ldap.CONNECT_ERROR as err:
                raise LDAPAuthenticationError(
                    f"Unable to connect to LDAP server with STARTTLS: {str(err)}"
                ) from err
            except ldap.SERVER_DOWN as err:
                raise LDAPAuthenticationError(
                    f"LDAP server {self.uri.geturl()} is unreachable: {err}"
                ) from err
        return connection

    def _get_user_info(
        self, connection: ldap.ldapobject.LDAPObject, user_dn: str
    ) -> Tuple[str, int]:
        """Return fullname and primary group number from the provided user DN."""
        search_filter = f"(objectClass={self.user_class})"
        try:
            results = connection.search_s(
                user_dn,
                ldap.SCOPE_BASE,
                search_filter,
                [self.user_fullname_attribute, self.user_primary_group_attribute],
            )
        except ldap.NO_SUCH_OBJECT as err:
            raise LDAPAuthenticationError(f"Unable to find user DN {user_dn}") from err
        logger.debug(
            "LDAP search base: %s, scope: base filter: %s, results: %s",
            user_dn,
            search_filter,
            str(results),
        )
        if not len(results):
            raise LDAPAuthenticationError(
                f"User not found in LDAP with class {self.user_class}"
            )
        try:
            fullname = results[0][1][self.user_fullname_attribute][0].decode()
        except KeyError as err:
            raise LDAPAuthenticationError(
                f"Unable to extract user full name with {self.group_name_attribute} "
                "attribute from user entries"
            ) from err
        try:
            gid = int(results[0][1][self.user_primary_group_attribute][0])
        except KeyError:
            logger.warning(
                "Unable to extract user primary group with %s attribute from user "
                "entry",
                self.user_primary_group_attribute,
            )
            gid = None
        return fullname, gid

    def _get_groups(
        self,
        connection: ldap.ldapobject.LDAPObject,
        user_name: str,
        user_dn: str,
        gid: Optional[int],
    ) -> List[str]:
        """Return the list of groups whose provided user is member, including its
        primary group ID. This function supports both RFC 2307 (aka. NIS schema) and
        RFC 2307bis schema."""
        # In standard RFC 2307 (aka. NIS) schema, group members are declared with
        # memberUid attributes (with user cn as values).
        #
        # In RFC 2307 bis schema, group members are declared with member attributes
        # (with full user dn as values).
        #
        # In both cases, user primary group declared in user entry (gid argument) must
        # not be forgiven if defined.
        object_class_filter = "".join(
            [
                f"(objectClass={object_class})"
                for object_class in self.group_object_classes
            ]
        )
        gid_filter = f"(gidNumber={gid})" if gid is not None else ""
        search_filter = (
            "(&"
            f"(|{object_class_filter})"
            f"(|(memberUid={ldap.filter.escape_filter_chars(user_name)})"
            f"(member={ldap.filter.escape_filter_chars(user_dn)}){gid_filter}))"
        )
        try:
            results = connection.search_s(
                self.group_base,
                ldap.SCOPE_SUBTREE,
                search_filter,
                [self.group_name_attribute],
            )
        except ldap.NO_SUCH_OBJECT as err:
            raise LDAPAuthenticationError(
                f"Unable to find group base {self.group_base}"
            ) from err
        logger.debug(
            "LDAP search base: %s, scope: subtree, filter: %s, results: %s",
            self.group_base,
            search_filter,
            str(results),
        )
        if not len(results):
            logger.warning(
                "Unable to find groups in LDAP for user %s%s",
                user_name,
                f" or gidNumber {gid}" if gid is not None else "",
            )
        try:
            return [
                result[1][self.group_name_attribute][0].decode() for result in results
            ]
        except KeyError as err:
            raise LDAPAuthenticationError(
                f"Unable to extract group name with {self.group_name_attribute} "
                "attribute from group entries"
            ) from err

    def _in_restricted_groups(self, groups: List[str]):
        """Return False if restricted groups are set and none of the groups in argument
        matches the restricted groups. If either restricted groups are unset or any of
        the groups in argument is in restricted group, True is returned."""
        return not (
            self.restricted_groups is not None
            and len(self.restricted_groups)
            and not any([group in self.restricted_groups for group in groups])
        )

    def _bind(self, connection):
        """Bind connection with provided dn/password. Binding is skipped if bind_dn
        attribute is None. LDAPAuthentication is raised if either bind_password
        attribute is None (while bind_dn is defined) or LDAP server returns invalid
        credential error."""
        if self.bind_dn is None:
            return
        logger.debug("Using DN %s to bind to LDAP directory", self.bind_dn)
        try:
            assert self.bind_password is not None
        except AssertionError as err:
            raise LDAPAuthenticationError(
                f"Password to authenticate with bind DN {self.bind_dn} is required"
            ) from err
        try:
            connection.simple_bind_s(self.bind_dn, self.bind_password)
        except ldap.INVALID_CREDENTIALS as err:
            raise LDAPAuthenticationError("Invalid bind DN or password") from err
        except ldap.SERVER_DOWN as err:
            raise LDAPAuthenticationError(
                f"LDAP server {self.uri.geturl()} is unreachable: {err}"
            ) from err

    def _lookup_user_dn(self, user):
        """Return the DN of the given user in user base subtree. If lookup_user_dn flag
        is False, just concatenate of the user name attribute, the provided user name
        and the user base. Else, bind to LDAP directory with bind_{dn,password} if
        provided and search for the user DN in subtree scope. Check there is only one
        matching result and return the DN. Raise LDAPAuthenticationError when user base
        not found and when number of results is not one."""

        # If lookup_user_dn flag is disabled, just return the concatenation of the user
        # name attribute, the provided user name and the user base.
        if not self.lookup_user_dn:
            return f"{self.user_name_attribute}={user},{self.user_base}"

        connection = self.connection()

        # Bind with bind_{dn,password} if defined.
        self._bind(connection)

        search_filter = (
            f"(&(objectClass={self.user_class})"
            f"({self.user_name_attribute}={ldap.filter.escape_filter_chars(user)}))"
        )
        try:
            results = connection.search_s(
                self.user_base,
                ldap.SCOPE_SUBTREE,
                search_filter,
                [self.user_name_attribute],
            )
        except ldap.SERVER_DOWN as err:
            raise LDAPAuthenticationError(
                f"LDAP server {self.uri.geturl()} is unreachable: {err}"
            ) from err
        except ldap.NO_SUCH_OBJECT as err:
            raise LDAPAuthenticationError(
                f"Unable to find user base {self.user_base}"
            ) from err
        except ldap.OPERATIONS_ERROR as err:
            raise LDAPAuthenticationError(
                f"Operations error on user DN lookup: {err}"
            ) from err
        finally:
            connection.unbind_s()
        logger.debug(
            "LDAP search base: %s, scope: subtree, filter: %s, results: %s",
            self.user_base,
            search_filter,
            str(results),
        )
        # A user that cannot be resolved to exactly one entry (not found, or several
        # matches) must return the same generic error as a wrong password, otherwise
        # the different messages allow username enumeration (CWE-204). The specific
        # reason is logged below for diagnosis.
        if not len(results):
            logger.warning(
                "Unable to find user %s=%s in LDAP in base %s subtree",
                self.user_name_attribute,
                user,
                self.user_base,
            )
            raise LDAPAuthenticationError(INVALID_CREDENTIALS_MESSAGE)
        if len(results) > 1:
            logger.warning(
                "Too many users found (%d) with %s=%s in LDAP in base %s subtree",
                len(results),
                self.user_name_attribute,
                user,
                self.user_base,
            )
            raise LDAPAuthenticationError(INVALID_CREDENTIALS_MESSAGE)
        # Return DN of this unique result
        return results[0][0]

    def login(self, user: str, password: str) -> AuthenticatedUser:
        """Verify provided user/password are valid and return the corresponding
        AuthenticatedUser. Raise LDAPAuthenticationError if restricted groups are set
        and the user in not member of any of these groups."""
        fullname = None
        groups = None

        # Reject missing, non-string or empty credentials before any LDAP
        # operation. An empty password in particular must never reach
        # simple_bind_s(): per RFC 4513 section 5.1.2 it triggers an
        # "unauthenticated bind" that some servers accept as a success,
        # allowing authentication as any existing user.
        if not isinstance(user, str) or not isinstance(password, str):
            raise LDAPAuthenticationError("Invalid authentication request")
        if not user.strip() or not password:
            raise LDAPAuthenticationError(INVALID_CREDENTIALS_MESSAGE)

        # Lookup user DN in user base.
        user_dn = self._lookup_user_dn(user)
        logger.debug("DN user for authentication of user %s: %s", user, user_dn)

        connection = self.connection()
        try:
            # Bind with user password to test their credentials
            connection.simple_bind_s(user_dn, password)

            # Unless lookup as user is enabled, close current connection with
            # authenticated user credentials, open another connection and bind with
            # service dn (if defined).
            if not self.lookup_as_user:
                logger.debug("Re-initialize LDAP connection to avoid lookup as user")
                connection.unbind_s()
                connection = self.connection()
                self._bind(connection)

            fullname, gid = self._get_user_info(connection, user_dn)
            groups = self._get_groups(connection, user, user_dn, gid)
        except ldap.SERVER_DOWN as err:
            raise LDAPAuthenticationError(
                f"LDAP server {self.uri.geturl()} is unreachable: {err}"
            ) from err
        except ldap.INVALID_CREDENTIALS as err:
            raise LDAPAuthenticationError(INVALID_CREDENTIALS_MESSAGE) from err
        except ldap.UNWILLING_TO_PERFORM as err:
            # A locked or disabled account makes the server refuse the bind. Log the
            # reason but return the generic error to avoid revealing the account exists.
            logger.warning(
                "LDAP server unwilling to perform bind for user %s: %s", user, str(err)
            )
            raise LDAPAuthenticationError(INVALID_CREDENTIALS_MESSAGE) from err
        finally:
            connection.unbind_s()
        if not self._in_restricted_groups(groups):
            raise LDAPAuthenticationError(
                f"User {user} is not member of restricted groups"
            )
        return AuthenticatedUser(login=user, fullname=fullname, groups=groups)

    def _paged_search(
        self,
        connection: ldap.ldapobject.LDAPObject,
        base: str,
        scope: int,
        filterstr: str,
        attrlist: List[str],
    ) -> list:
        """Search LDAP directory with Simple Paged Results control (RFC 2696) and
        return all results, in the same format as LDAPObject.search_s(). The control
        is not critical, servers which do not support it return all results at once,
        as without the control."""
        control = SimplePagedResultsControl(
            criticality=False, size=self.page_size, cookie=""
        )
        results = []
        while True:
            msgid = connection.search_ext(
                base, scope, filterstr, attrlist, serverctrls=[control]
            )
            _, data, _, response_controls = connection.result3(msgid)
            results.extend(data)
            cookie = None
            for response_control in response_controls or []:
                if response_control.controlType == ldap.CONTROL_PAGEDRESULTS:
                    cookie = response_control.cookie
                    break
            # Stop when server does not send paged results control or when the
            # returned cookie is empty, meaning the last page has been received.
            if not cookie:
                break
            control.cookie = cookie
        return results

    def _list_user_dn(self, connection):
        """Return list of all users name/pairs pairs in LDAP directory."""
        search_filter = f"(objectClass={self.user_class})"
        try:
            results = self._paged_search(
                connection,
                self.user_base,
                ldap.SCOPE_SUBTREE,
                search_filter,
                [self.user_name_attribute],
            )
        except ldap.NO_SUCH_OBJECT as err:
            raise LDAPAuthenticationError(
                f"Unable to find user base {self.user_base}"
            ) from err
        except ldap.SIZELIMIT_EXCEEDED as err:
            raise LDAPAuthenticationError(
                f"LDAP server size limit exceeded on users search in base "
                f"{self.user_base}, the server size limit for paged results must be "
                "raised"
            ) from err
        except ldap.OPERATIONS_ERROR as err:
            raise LDAPAuthenticationError(
                f"Operations error on users search: {err}"
            ) from err
        logger.debug(
            "LDAP search base: %s, scope: subtree, filter: %s, results: %s",
            self.user_base,
            search_filter,
            str(results),
        )
        if not len(results):
            logger.warning(
                "Unable to find users in LDAP in base %s subtree",
                self.user_base,
            )
            # Return an empty list to avoid further processing.
            return []

        # Pick results where user name attribute is found. If attribute not found in
        # any result, raise LDAPAuthenticationError.
        user_name_attribute_found = False
        picked = []
        for result in results:
            if self.user_name_attribute not in result[1]:
                logger.warning(
                    "Unable to find %s from user entry %s",
                    self.user_name_attribute,
                    result[0],
                )
                continue
            user_name_attribute_found = True
            picked.append((result[1][self.user_name_attribute][0].decode(), result[0]))
        if not user_name_attribute_found:
            raise LDAPAuthenticationError(
                f"Unable to extract user {self.user_name_attribute} from user entries"
            )
        return picked

    def users(self, with_groups: bool = False) -> List[AuthenticatedUser]:
        """Return list of AuthenticatedUser available in LDAP directory. If with_groups
        is True, the groups attribute of the AuthenticatedUsers is also initialized with
        the list of their groups. If with_groups is True and restricted groups are set,
        all users whose groups do not match any of the restricted groups are
        discarded."""
        result = []
        connection = self.connection()

        # Bind with bind_{dn,password} if defined.
        self._bind(connection)

        try:
            for user, user_dn in self._list_user_dn(connection):
                fullname, gid = self._get_user_info(connection, user_dn)
                groups = []
                if with_groups:
                    groups = self._get_groups(connection, user, user_dn, gid)
                    # Skip the user if not member of any of the restricted groups
                    if not self._in_restricted_groups(groups):
                        logger.debug(
                            "Discarding user %s not member of restricted groups", user
                        )
                        continue
                result.append(
                    AuthenticatedUser(login=user, fullname=fullname, groups=groups)
                )
        except ldap.SERVER_DOWN as err:
            raise LDAPAuthenticationError(
                f"LDAP server {self.uri.geturl()} is unreachable: {err}"
            ) from err
        except ldap.UNWILLING_TO_PERFORM as err:
            raise LDAPAuthenticationError(
                f"LDAP server is unwilling to perform: {str(err)}"
            ) from err
        finally:
            connection.unbind_s()
        return result
