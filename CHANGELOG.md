# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.11.0] - 2026-11-30

### Added

- auth: Accept optional `page_size` on `LDAPAuthentifier` to control the number
  of entries requested per page when listing users (#41).

### Fixed

- auth: Use LDAP Simple Paged Results control (RFC 2696) to list users in
  `LDAPAuthentifier.users()`, so directories with more users than the server
  size limit no longer fail with `ldap.SIZELIMIT_EXCEEDED`. When the server
  still enforces a size limit on paged results, raise an explicit
  `LDAPAuthenticationError` (#41).
- web: Answer HTTP/401 unauthorized instead of HTTP/403 forbidden in
  `check_jwt` and `rbac_action` decorators when the request does not provide a
  bearer token. HTTP/403 is still returned to authenticated users, including
  anonymous tokens, not allowed to perform the action by the RBAC policy (#116).

## [1.10.0] - 2026-10-29

### Added

- log: Send records below WARNING to a separate stream in `setup_logger()` via
  optional `stream` and `error_stream` (#98).
- log: Export `component_flag_filter()` so custom handlers can apply the same
  component allow-list as `setup_logger()` (#99).
- auth: Accept optional `trace_level` on `LDAPAuthentifier`, falling back to
  `RFL_AUTH_LDAP_TRACE_LEVEL` when omitted, and forward it to
  `ldap.initialize()` (#101).

### Changed

- auth: Append the original `ldap.SERVER_DOWN` error to
  `LDAPAuthenticationError` when the LDAP server is unreachable (#100).

### Fixed

- auth: Reject missing, non-string, blank usernames and empty passwords in
  `LDAPAuthentifier.login()` before any LDAP operation, so an empty password
  cannot succeed as an unauthenticated bind (RFC 4513). Contribution from
  @AugustoMagalhaes.
- auth: Return the same generic "Invalid user or password" error from
  `LDAPAuthentifier` when a user cannot be resolved or the LDAP server refuses
  the bind (locked or disabled account), so those cases cannot be distinguished
  from a wrong password and used for username enumeration (CWE-204) (#103).
  Contribution from @AugustoMagalhaes.

## [1.9.0] - 2026-07-09

### Added

- build:
  - Support setuptools.packages.find.where directive in setup converter.
  - Support setuptools.data-files directives in setup converter.
- log: Support log levels higher than INFO in `setup_logger()` (#89).

### Changed

- build: Make `authors` optional in setup converter (omit `author` and
  `author_email` when not specified).

### Fixed

- log: Clear handlers in `setup_logger()` by default to avoid duplicate log
  lines, with optional clear=False to keep existing handlers (#88).
- auth:
  - LDAP debug log search base error.
  - LDAP TLS certificate validation with default system CA trust store by
    preferring PEM bundle (CAFILE) over capath (CADIR).

## [1.8.0] - 2026-05-22

### Added
- build: Provide `expand` unittest parameterization decorator in
  `rfl.build.testing.params` as alternative to parameterized library (#75).
- settings: Support optional section-level documentation via `_doc` in settings
  definition (#80).
- auth: Add `OIDCClient` for OpenID Connect Authorization Code flow (#76).
- auth: Add `[all]` extra on `RFL.authentication` to install all authentication
  backends (jwt, ldap, oidc) (#84).

### Changed
- auth: Move PyJWT and python-ldap from core dependencies to optional `[jwt]` and
  `[ldap]` extras on `RFL.authentication`; add `[all]` extra for the full stack
  (#84).
- web: Depend on `RFL.authentication[jwt]` so web no longer pulls LDAP
  transitively (#84).

## [1.7.0] - 2026-05-08

### Added
- perms: Support deprecation of actions with optional replacement in
  authorization policy definition (#64).

### Changed
- build: Make tool > setuptools section optional in `pyproject.toml` loaded by
  `setup.py` wrapper.

### Fixed
- auth: Escape user-provided values in LDAP search filters to prevent LDAP
  injection attacks and support values with parenthesis (#63).
- log: Strict Python 3.6 compatibility in subprocess.Popen() call (#67).

## [1.6.0] - 2025-10-10

### Added
- log:
  - Introduce AutoPager context manager for auto-paging feature on TTY (#44).
  - Add dependency on `rfl.core`.

### Changed
- Change license from GPLv3+ to LGPLv3+.

## [1.5.0] - 2025-06-27

### Added
- auth: Allow rebind connection with service bind credentials after successful
  user authentication to retrieve user information and groups (#57).
  Contribution from @Cornelicorn.

### Fixed
- pkg: Adopt PEP 639 to declare license in package metadata with SPDX notation
  and fix deprecation notice raised by external build package (#52).

## [1.4.0] - 2025-04-11

### Added
- log:
  - Support de-facto standard `NO_COLOR` environment variable by disabling ANSI
    colors when this variable is set with non-empty value (#45).
  - Support optional logger component used as prefix of every log entries.
- settings: Support parameters deprecation (#48).
- auth:
  - Introduce `JWTBaseManager` for more generic and versatile JWT encode and
    decode management with custom claimset.
  - Introduce `jwt_validate_expiration()` function to load and validate
    expiration of JWT without its signature.

### Changed
- log: Disable debug by default with `DaemonFormatter` similarly to
  `TTYFormatter`.

### Fixed
- auth:
  - Catch `ldap.OPERATIONS_ERROR` on LDAP users list and user DN lookup
    searches (#40).
  - Support binary non-ascii JWT private signature key by default with option to
    expect text key.

## [1.3.0] - 2025-02-03

### Added
- auth:
  - Introduce `AnonymousUser` class as a child of `AuthenticatedUser` with
    `is_anonynous()` on `AuthenticatedUser` class to tell if user is anonymous.
  - Add posibility to lookup user DN in the scope of user base subtree before
    trying authentication instead of expecting the DN is the basic concatenation
    of the user name attribute, the login and the user base (#30→#36).
- perms: Add `RBACPolicyManager.disable_anonymous()` as a mean to disable
  anonymous role even if defined in loaded authorization policy (#35→#39)

### Changed
- web: Change error description and log message when unauthorized to access
  endpoint with `@rbac_action` decorator with anonymous token in order to match
  access without token.

### Fixed
- perms: Fix retrieval of anonymous user permissions as defined in authorization
  policy (#29→#31).
- web:
  - Deny access without bearer token in `@check_jwt` and `@rbac_action`
    decorators (#33,#37→#34,#38).
  - Add missing dependency on Flask package.

## [1.2.0] - 2024-11-26

### Added
- settings: print list parameters as comma-separated list of values for more
  readability (#27).

### Changed
- permissions: Do not attribute anonymous role by default anymore to
  authenticated users.

### Fixed
- core: `AttributeError` with `asyncio.tasks._gather` on Python 3.6 (#23).
- settings:
  - Print URL as readable string in dumps (#25).
  - Print IP/network addresses as readable strings in dumps (#26).

## [1.1.1] - 2024-11-05

### Added
- web: Add warning log entry in case of JWT decode error.

### Fixed
- settings: Valid ip and network default values were wrongly reported having the
  wrong type.

## [1.1.0] - 2024-10-18

### Added
- core: Introduce `asyncio` module with `asyncio_run()` wrapper with a
  backported version of `asyncio.run()` compatible with Python 3.6 (#11).
- settings:
  - Add `dump()` method on `RuntimeSettings` class to print all settings with
    their value and origin on standard output.
  - Add `name` attribute on `SettingsDefinitionLoaderYaml` and
    `RuntimeSettingsSiteLoaderIni` classes.
  - Add `_origin` dict attribute on `RuntimeSettingsSection` to keep tracks of
    origin of parameters values.
  - Support new `password` type of parameters, similar to strings but it is not
    printed as clear text when dumped (#7).
  - Support new `ip` and `network` types of parameters which return Python
    `ipaddress.IPv{4,6}Address` and `ipaddress.IPv{4,6}Network` objects
    respectively (#8).

### Fixed
- auth: When retrieving users with `users()` method, raise
  `LDAPAuthenticationError` only when user name attribute is missing in all
  retrieved user entries, instead of raising as soon as it is missing in any
  user entry. Warning log message is emitted for all user entries that miss the
  attribute (#12).

## [1.0.3] - 2024-08-30

### Added
- core: Introduce `utils` module with `shlex_join` function to backport
  `shlex.join()` from Python >= 3.8.
- auth:
  - Add `user_primary_group_attribute` argument to `LDAPAuthentifier` class
    initializer with default value _gidNumber_ to define an alternative
    user primary group ID attribute (#4).
  - Add `group_object_classes` argument to `LDAPAuthentifier` class
    initializer with default values _posixGroup_ and _groupOfNames_ to define
    alternative LDAP group object classes (#6).

### Changed
- auth: Support absence of primary group attribute optional in LDAP user
  entries (#5).

### Fixed
- auth: Handle `UnicodeDecodeError` when loading JWT private key (#3).

## [1.0.2] - 2024-06-19

### Added
- auth: Add `user_name_attribute` argument with default value _uid_ to
  `LDAPAuthentifier` class initializer to specify an alternative user name
  attribute (#2).
- build: Support explicit packages list without find, lack of dependencies, lack
  of urls, lack and file license in PEP 518 → setup.py script generator.

### Changed
- auth: Add default values for `cacert`, `user_class`, `user_fullname_attribute`
  and `group_name_attribute` arguments of `LDAPAuthentifier` class initializer.

## [1.0.1] - 2024-05-08

### Changed
- pkgs: add `project` and `build-system` sections in main `pyproject.toml` to
  satisfy requirements of packaging build systems.

## [1.0.0] - 2024-04-08

[unreleased]: https://github.com/rackslab/RFL/compare/v1.11.0...HEAD
[1.11.0]: https://github.com/rackslab/RFL/releases/tag/v1.11.0
[1.10.0]: https://github.com/rackslab/RFL/releases/tag/v1.10.0
[1.9.0]: https://github.com/rackslab/RFL/releases/tag/v1.9.0
[1.8.0]: https://github.com/rackslab/RFL/releases/tag/v1.8.0
[1.7.0]: https://github.com/rackslab/RFL/releases/tag/v1.7.0
[1.6.0]: https://github.com/rackslab/RFL/releases/tag/v1.6.0
[1.5.0]: https://github.com/rackslab/RFL/releases/tag/v1.5.0
[1.4.0]: https://github.com/rackslab/RFL/releases/tag/v1.4.0
[1.3.0]: https://github.com/rackslab/RFL/releases/tag/v1.3.0
[1.2.0]: https://github.com/rackslab/RFL/releases/tag/v1.2.0
[1.1.1]: https://github.com/rackslab/RFL/releases/tag/v1.1.1
[1.1.0]: https://github.com/rackslab/RFL/releases/tag/v1.1.0
[1.0.3]: https://github.com/rackslab/RFL/releases/tag/v1.0.3
[1.0.2]: https://github.com/rackslab/RFL/releases/tag/v1.0.2
[1.0.1]: https://github.com/rackslab/RFL/releases/tag/v1.0.1
[1.0.0]: https://github.com/rackslab/RFL/releases/tag/v1.0.0
