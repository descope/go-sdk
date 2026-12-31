# Changelog

## [1.47.0](https://github.com/descope/go-sdk/compare/v1.46.0...v1.47.0) (2026-12-31)


### Features

* **types:** add LastUsedTime to access keys ([#995](https://github.com/descope/go-sdk/issues/995)) ([3d5d4c9](https://github.com/descope/go-sdk/commit/3d5d4c933e2acfffe782e23572a0b83fa6811d71))

## [1.46.0](https://github.com/descope/go-sdk/compare/v1.45.0...v1.46.0) (2026-12-28)


### Features

* **types:** add roleIds to user response ([#783](https://github.com/descope/go-sdk/issues/783)) ([f47540a](https://github.com/descope/go-sdk/commit/f47540ae69a2daf943b963a9f31ba772eb83a5f5))

## [1.45.0](https://github.com/descope/go-sdk/compare/v1.44.0...v1.45.0) (2026-12-27)


### Features

* **mgmt:** manage the tenant a user last selected per application ([#986](https://github.com/descope/go-sdk/issues/986)) ([8d6f2f1](https://github.com/descope/go-sdk/commit/8d6f2f129d3805a477813f5e81a3203ab92bab2e))
* **mgmt:** search users by their status in a tenant ([#991](https://github.com/descope/go-sdk/issues/991)) ([1c0b94d](https://github.com/descope/go-sdk/commit/1c0b94d3eb0c67084f43965fe4f04f7892f68c5f))
* validate the audience of a session token ([#988](https://github.com/descope/go-sdk/issues/988)) ([8a3ec10](https://github.com/descope/go-sdk/commit/8a3ec1029b9674a8f85bc00bcb6c42ea31ec27a4))

## [1.44.0](https://github.com/descope/go-sdk/compare/v1.43.1...v1.44.0) (2026-12-22)


### Features

* **api:** expose the SDK instance UUID ([#984](https://github.com/descope/go-sdk/issues/984)) ([f8db8ed](https://github.com/descope/go-sdk/commit/f8db8ed55914b6ce4da67da55cdf10c2a14e9095))
* **license:** send x-descope-fga-license header on FGA requests ([#975](https://github.com/descope/go-sdk/issues/975)) ([6900654](https://github.com/descope/go-sdk/commit/690065458ed5c035595ae260046dfda0909e570b))
* **mgmt:** add SCIM key management with expiry and permitted IPs ([#981](https://github.com/descope/go-sdk/issues/981)) ([489ed09](https://github.com/descope/go-sdk/commit/489ed09adb4ca8fe8f63b1d74d9e640eaeccb670))
* **mgmt:** add tenant domain verification APIs ([#983](https://github.com/descope/go-sdk/issues/983)) ([5dc88b0](https://github.com/descope/go-sdk/commit/5dc88b03025fc03e95b2332b1bd11ac06ed37999))
* **mgmt:** bind access keys to a resource and its permission scopes ([#974](https://github.com/descope/go-sdk/issues/974)) ([f1e1789](https://github.com/descope/go-sdk/commit/f1e17894205071a945664ccbc1a45df892eaa60a))
* **mgmt:** expose user's per-tenant status in user tenant associations ([#982](https://github.com/descope/go-sdk/issues/982)) ([e9ee0c7](https://github.com/descope/go-sdk/commit/e9ee0c7cc0b9e4998b2c1afb2561872d04c33493))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.43.1 ([#969](https://github.com/descope/go-sdk/issues/969)) ([c8df2aa](https://github.com/descope/go-sdk/commit/c8df2aa0cbea784c450ba95c403b5d4e643c4e23))

## [1.43.1](https://github.com/descope/go-sdk/compare/v1.43.0...v1.43.1) (2026-12-06)


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.43.0 ([#967](https://github.com/descope/go-sdk/issues/967)) ([157a2be](https://github.com/descope/go-sdk/commit/157a2bec3bd36bf9ead6881b91f8397eb1476db3))

## [1.43.0](https://github.com/descope/go-sdk/compare/v1.42.0...v1.43.0) (2026-12-06)


### Features

* signing key management: rotate, create additional, revoke, list ([#964](https://github.com/descope/go-sdk/issues/964)) ([1ef8c92](https://github.com/descope/go-sdk/commit/1ef8c929e78b11a37e4e3b5d5ce2c49da706165a))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.42.0 ([#965](https://github.com/descope/go-sdk/issues/965)) ([9789e5c](https://github.com/descope/go-sdk/commit/9789e5c56f141881c1c4808e8b2271fac2c4b089))

## [1.42.0](https://github.com/descope/go-sdk/compare/v1.41.1...v1.42.0) (2026-12-05)


### Features

* **auth:** verify ML-DSA-44 session tokens and move to jwx v3 ([#957](https://github.com/descope/go-sdk/issues/957)) ([ec833e5](https://github.com/descope/go-sdk/commit/ec833e5681c997d941d64aad7d9f09a73cf7c852))
* **mgmt:** agentic flag and createdBy owner on third party applications ([#947](https://github.com/descope/go-sdk/issues/947)) ([ac2a1ce](https://github.com/descope/go-sdk/commit/ac2a1ce895966fbce3d00331f1df3027fc21bc98))
* **mgmt:** async snapshot import and import status polling ([#952](https://github.com/descope/go-sdk/issues/952)) ([c54b056](https://github.com/descope/go-sdk/commit/c54b056becd7cbdeb4a0d26df2c680fcb3661d7f))
* **mgmt:** session settings on third party applications ([#951](https://github.com/descope/go-sdk/issues/951)) ([68f7187](https://github.com/descope/go-sdk/commit/68f71879feb127f6f49a5af6a3df90cd290a95b3))
* **mgmt:** token hook settings on third party applications ([#955](https://github.com/descope/go-sdk/issues/955)) ([1f93f28](https://github.com/descope/go-sdk/commit/1f93f284628e068209ec0e7634735104874f1f3d))
* **sso:** add accepted audiences to SAML SSO settings ([#944](https://github.com/descope/go-sdk/issues/944)) ([68013fa](https://github.com/descope/go-sdk/commit/68013fa7d8871ae6ab2e5f5c16b40c2724edb009))
* **sso:** default FGA relations per SSO configuration ([#950](https://github.com/descope/go-sdk/issues/950)) ([b457056](https://github.com/descope/go-sdk/commit/b457056e3fd2f61fe2111e6ee5676b98de7fe033))
* **sso:** SAML single logout for tenant SSO configurations ([#939](https://github.com/descope/go-sdk/issues/939)) ([6d64311](https://github.com/descope/go-sdk/commit/6d64311e53683cbc969d9f8a292341cc4bc2261c))


### Bug Fixes

* **auth:** accept only session tokens in ValidateSession ([#953](https://github.com/descope/go-sdk/issues/953)) ([cd125ad](https://github.com/descope/go-sdk/commit/cd125ad39d2ea4560f788f0bd552b4a3bcc7a32b))
* **auth:** apply session cookie skip to ML-DSA tokens only ([#960](https://github.com/descope/go-sdk/issues/960)) ([d30ec47](https://github.com/descope/go-sdk/commit/d30ec474bf8a5c287c4133693456b5731fa997fd))
* **auth:** never set an ML-DSA session token as a cookie ([#959](https://github.com/descope/go-sdk/issues/959)) ([c590647](https://github.com/descope/go-sdk/commit/c5906475447496881d5ccb1a5b4db1cec75e69f1))
* **auth:** send protocol version only while an ML-DSA key is cached and fall back to v2 keys on a non key set response ([#961](https://github.com/descope/go-sdk/issues/961)) ([427e196](https://github.com/descope/go-sdk/commit/427e196017f35a31a8d24fec99abcdd5b115c2d1))
* **deps:** update module github.com/descope/go-sdk to v1.41.1 ([#945](https://github.com/descope/go-sdk/issues/945)) ([948833e](https://github.com/descope/go-sdk/commit/948833ea4abc8da17a2b525cc53142a39021b9dc))
* **sdk:** test untested paths, simplify regex, enforce tls 1.2+ ([#708](https://github.com/descope/go-sdk/issues/708)) ([220b39a](https://github.com/descope/go-sdk/commit/220b39aaed562f76b422286436fd371fa80936f9))

## [1.41.1](https://github.com/descope/go-sdk/compare/v1.41.0...v1.41.1) (2026-11-24)


### Bug Fixes

* **auth:** reject session tokens and DPoP proofs that are not in compact serialization ([GHSA-8522-j4cv-7h27](https://github.com/descope/go-sdk/security/advisories/GHSA-8522-j4cv-7h27)) ([3633f6e](https://github.com/descope/go-sdk/commit/3633f6e6d))
* **deps:** update module github.com/descope/go-sdk to v1.41.0 ([#942](https://github.com/descope/go-sdk/issues/942)) ([35679d1](https://github.com/descope/go-sdk/commit/35679d113d9f68e4661d7c4be426f8b840663f30))

## [1.41.0](https://github.com/descope/go-sdk/compare/v1.40.0...v1.41.0) (2026-11-23)


### Features

* optional Strict on tenant and user write requests ([#936](https://github.com/descope/go-sdk/issues/936)) ([b243224](https://github.com/descope/go-sdk/commit/b2432243b790962c5c4b690763c81d3092f2fe40))
* **tenant:** configure SSO Setup Suite settings on tenant settings ([#940](https://github.com/descope/go-sdk/issues/940)) ([387934a](https://github.com/descope/go-sdk/commit/387934abb27259f875005a1a634c923ae5e5554b))


### Bug Fixes

* **auth:** reject refresh tokens used as session tokens ([#937](https://github.com/descope/go-sdk/issues/937)) ([2e7e767](https://github.com/descope/go-sdk/commit/2e7e7671e8163473f3f85cac20906f0991c817a5))
* **deps:** update module github.com/descope/go-sdk to v1.40.0 ([#933](https://github.com/descope/go-sdk/issues/933)) ([34b886a](https://github.com/descope/go-sdk/commit/34b886aa3ab58078913a9f3cbc2b94419b57542b))
* omit auth management key when exchanging an access key ([#938](https://github.com/descope/go-sdk/issues/938)) ([da4bec0](https://github.com/descope/go-sdk/commit/da4bec02e4a3d9f9a36de4e48fbb1c33863858ca))
* report go sdk build version and checksum headers ([#941](https://github.com/descope/go-sdk/issues/941)) ([28f8e7e](https://github.com/descope/go-sdk/commit/28f8e7e79920f9d48a38a64184405cdf3fd75a6d))

## [1.40.0](https://github.com/descope/go-sdk/compare/v1.39.1...v1.40.0) (2026-11-11)


### Features

* **auth:** decrypt encrypted (JWE) session tokens ([#916](https://github.com/descope/go-sdk/issues/916)) ([50764b9](https://github.com/descope/go-sdk/commit/50764b956d33f7f787f9ee6af38604e4475af31e))
* **mgmt:** log out sessions by creation time ([#918](https://github.com/descope/go-sdk/issues/918)) ([a02fe9d](https://github.com/descope/go-sdk/commit/a02fe9d35371bc8922ed58b35875d8f47bfe12b0))
* **ssoapplication:** add SAML single logout and OIDC logout propagation settings ([#928](https://github.com/descope/go-sdk/issues/928)) ([aeccb3b](https://github.com/descope/go-sdk/commit/aeccb3b512b983a2371c6a9672a6d206839b9c36))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.39.1 ([#929](https://github.com/descope/go-sdk/issues/929)) ([7e29fa0](https://github.com/descope/go-sdk/commit/7e29fa088920dfdf8e7bc9211498362d9761c2f0))

## [1.39.1](https://github.com/descope/go-sdk/compare/v1.39.0...v1.39.1) (2026-11-09)


### Bug Fixes

* **auth:** refresh cached signing keys and rate limit unknown kid refetch ([#927](https://github.com/descope/go-sdk/issues/927)) ([2917903](https://github.com/descope/go-sdk/commit/2917903edfa4c6be85172214e906afd55deac693))
* **deps:** update module github.com/descope/go-sdk to v1.39.0 ([#920](https://github.com/descope/go-sdk/issues/920)) ([77e4450](https://github.com/descope/go-sdk/commit/77e4450987ef7f16bd86648efeadff5adb1fe72e))

## [1.39.0](https://github.com/descope/go-sdk/compare/v1.38.0...v1.39.0) (2026-11-05)


### Features

* add create third party application consent to management ([#919](https://github.com/descope/go-sdk/issues/919)) ([e1439c2](https://github.com/descope/go-sdk/commit/e1439c291463f73322626b94d26aaf2b51e336bf))
* **mgmt:** allow updating management key roles ([#891](https://github.com/descope/go-sdk/issues/891)) ([8fa1b51](https://github.com/descope/go-sdk/commit/8fa1b511a0ac4fa10c343f155ce0987d34d0e77b))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.38.0 ([#878](https://github.com/descope/go-sdk/issues/878)) ([12c8c20](https://github.com/descope/go-sdk/commit/12c8c201d8e147ed5d9b2efa0bdfd93c19020bbd))

## [1.38.0](https://github.com/descope/go-sdk/compare/v1.37.0...v1.38.0) (2026-10-19)


### Features

* **lists:** check multiple texts in a text list with CheckTexts ([#875](https://github.com/descope/go-sdk/issues/875)) ([aee2cf1](https://github.com/descope/go-sdk/commit/aee2cf1fac2ce2e844682058dd9b9223903713a4))
* **user:** expose SCIM/SAML/OIDC provisioning tenant on user responses ([#874](https://github.com/descope/go-sdk/issues/874)) ([90ec550](https://github.com/descope/go-sdk/commit/90ec550e001a0a3b75ad6530a4aba1bf9e508141))
* **user:** expose the OIDC flag on user responses ([#876](https://github.com/descope/go-sdk/issues/876)) ([7a4293b](https://github.com/descope/go-sdk/commit/7a4293b7c5438324ade4e9e84032f7d1b24ea288))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.37.0 ([#871](https://github.com/descope/go-sdk/issues/871)) ([14a6f9b](https://github.com/descope/go-sdk/commit/14a6f9bda77b4da5d63730b32298e57ad776b162))

## [1.37.0](https://github.com/descope/go-sdk/compare/v1.36.0...v1.37.0) (2026-10-13)


### Features

* **sso:** turn off JIT provisioning per SSO configuration ([#870](https://github.com/descope/go-sdk/issues/870)) ([1325286](https://github.com/descope/go-sdk/commit/13252860b7965dd1c36841bfc402807cc231f225))
* **sso:** usePkce on tenant OIDC SSO settings ([#867](https://github.com/descope/go-sdk/issues/867)) ([bdcf6ef](https://github.com/descope/go-sdk/commit/bdcf6eff3efc33e5e5f85af68314e58bc3b67de5))
* support lock reason in user search ([#866](https://github.com/descope/go-sdk/issues/866)) ([6368b59](https://github.com/descope/go-sdk/commit/6368b59ab95fe765aee84a049d9b74a1a1b06a93))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.36.0 ([#864](https://github.com/descope/go-sdk/issues/864)) ([90da5d9](https://github.com/descope/go-sdk/commit/90da5d934d51872bcc65fb1aeea134908679c954))

## [1.36.0](https://github.com/descope/go-sdk/compare/v1.35.0...v1.36.0) (2026-10-05)


### Features

* add family account management API ([#857](https://github.com/descope/go-sdk/issues/857)) ([62f23fa](https://github.com/descope/go-sdk/commit/62f23fa9b020af6eb414f4d003b58731be93ae0f))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.35.0 ([#861](https://github.com/descope/go-sdk/issues/861)) ([49a8822](https://github.com/descope/go-sdk/commit/49a8822f1a3730d1136d7618ed8dcab9c96b4305))
* **mgmt:** send only the set fields on an inbound app patch ([#854](https://github.com/descope/go-sdk/issues/854)) ([012d409](https://github.com/descope/go-sdk/commit/012d4098928021f9d9d1eae7eac7a4e07585ccc8))
* **sso:** allow clearing default SSO roles ([#863](https://github.com/descope/go-sdk/issues/863)) ([b6f9b5a](https://github.com/descope/go-sdk/commit/b6f9b5a383cf9ec62cb49d84466f0b7711410f58))

## [1.35.0](https://github.com/descope/go-sdk/compare/v1.34.0...v1.35.0) (2026-09-29)


### Features

* **outbound-app:** add UseDcr and DcrURL fields to OutboundApp ([#860](https://github.com/descope/go-sdk/issues/860)) ([aafaea1](https://github.com/descope/go-sdk/commit/aafaea189c5c8d17d84d02ebaef01ceb5785d6d7))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.34.0 ([#858](https://github.com/descope/go-sdk/issues/858)) ([64d6077](https://github.com/descope/go-sdk/commit/64d6077bd4d4ca424d9f0614e47a7903cf988983))

## [1.34.0](https://github.com/descope/go-sdk/compare/v1.33.0...v1.34.0) (2026-09-27)


### Features

* **enchantedlink:** add SMS delivery support ([#852](https://github.com/descope/go-sdk/issues/852)) ([9aa7418](https://github.com/descope/go-sdk/commit/9aa741872aa212f1ff17483430d33c324855b8e3))
* **sso:** classify an SSO configuration as authentication only ([#855](https://github.com/descope/go-sdk/issues/855)) ([7f57e47](https://github.com/descope/go-sdk/commit/7f57e473120b775f19dc31cfb70705b89bb814c5))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.33.0 ([#847](https://github.com/descope/go-sdk/issues/847)) ([515a501](https://github.com/descope/go-sdk/commit/515a5015629f6840cd984a8854d100334c747838))
* **mgmt:** support ForceDPoP ([#853](https://github.com/descope/go-sdk/issues/853)) ([d065c94](https://github.com/descope/go-sdk/commit/d065c941dd7b9dc6dffb11143c7493c1744b04c3))

## [1.33.0](https://github.com/descope/go-sdk/compare/v1.32.0...v1.33.0) (2026-09-07)


### Features

* **sso:** allow disabling SAML AuthnRequest signing per SSO configuration ([#842](https://github.com/descope/go-sdk/issues/842)) ([1d66ea5](https://github.com/descope/go-sdk/commit/1d66ea527b196e350f549d4ba0ef3a237e65aae3))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.32.0 ([#843](https://github.com/descope/go-sdk/issues/843)) ([e9fb26e](https://github.com/descope/go-sdk/commit/e9fb26e75e9f583f6034b37e42fd7cbfae5156a2))
* **deps:** update module github.com/stretchr/testify to v1.12.1 ([#846](https://github.com/descope/go-sdk/issues/846)) ([9e91312](https://github.com/descope/go-sdk/commit/9e913126e792558dfe4c339d53632d6f21907518))

## [1.32.0](https://github.com/descope/go-sdk/compare/v1.31.0...v1.32.0) (2026-09-01)


### Features

* **mgmt:** add PatchTenant endpoint for partial tenant updates ([#841](https://github.com/descope/go-sdk/issues/841)) ([597ff5a](https://github.com/descope/go-sdk/commit/597ff5a8d45e002306107af13705ecf8baf4c6c6))
* **xaa:** expose the read-only project-level audience on the XAA load response ([#839](https://github.com/descope/go-sdk/issues/839)) ([ca58dbb](https://github.com/descope/go-sdk/commit/ca58dbb9ee3958d6850739d2c0ac0ace17c93f38))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.31.0 ([#837](https://github.com/descope/go-sdk/issues/837)) ([2474620](https://github.com/descope/go-sdk/commit/247462033ecede4dc2148b18499780ef124060d8))

## [1.31.0](https://github.com/descope/go-sdk/compare/v1.30.0...v1.31.0) (2026-08-24)


### Features

* **sso:** add ConfigureAuthType to enable or disable an SSO configuration ([#836](https://github.com/descope/go-sdk/issues/836)) ([679dad3](https://github.com/descope/go-sdk/commit/679dad3874016123bc06aa10850ffc2116892d06))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.30.0 ([#834](https://github.com/descope/go-sdk/issues/834)) ([1eb70cb](https://github.com/descope/go-sdk/commit/1eb70cbe11e1c9131e5869ff36e3d0adccedb4c8))

## [1.30.0](https://github.com/descope/go-sdk/compare/v1.29.1...v1.30.0) (2026-08-21)


### Features

* **xaa:** add cross-app access (ID-JAG) tenant config incl. attribute/group mapping ([#832](https://github.com/descope/go-sdk/issues/832)) ([1bf6f14](https://github.com/descope/go-sdk/commit/1bf6f145bd9ebc05140bd7c4b0508c91d320d75d))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.29.1 ([#830](https://github.com/descope/go-sdk/issues/830)) ([922282b](https://github.com/descope/go-sdk/commit/922282bea73f6402e8b745bbb9b7950df103500b))
* **deps:** update module github.com/stretchr/testify to v1.12.0 ([#833](https://github.com/descope/go-sdk/issues/833)) ([00393da](https://github.com/descope/go-sdk/commit/00393dac4eeb0558b5ff7cd95eb2bbf5ed90c97c))

## [1.29.1](https://github.com/descope/go-sdk/compare/v1.29.0...v1.29.1) (2026-08-15)


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.29.0 ([#820](https://github.com/descope/go-sdk/issues/820)) ([d72e55e](https://github.com/descope/go-sdk/commit/d72e55e552c93a379c3785c7799eb06a9795659a))
* resolve base URL before constructing the HTTP transport ([#829](https://github.com/descope/go-sdk/issues/829)) ([97e79bd](https://github.com/descope/go-sdk/commit/97e79bdd8d00ed0cb2b00fe19a3c950b6a555acd))

## [1.29.0](https://github.com/descope/go-sdk/compare/v1.28.0...v1.29.0) (2026-08-07)


### Features

* **auth:** expose tenantSSOID on SSO exchange and rotated refresh JWT on refresh ([#815](https://github.com/descope/go-sdk/issues/815)) ([0d01fd0](https://github.com/descope/go-sdk/commit/0d01fd008c9490592e5a02c9328336eca53f8736))
* **mgmt:** add RemoveRecoveryCodes user management method ([#818](https://github.com/descope/go-sdk/issues/818)) ([71d73ef](https://github.com/descope/go-sdk/commit/71d73ef9ecf46fab6ef5b28ed694148031190d14))
* **mgmt:** load external groups scoped to a specific SSO config ([#816](https://github.com/descope/go-sdk/issues/816)) ([82c7cb3](https://github.com/descope/go-sdk/commit/82c7cb3da59e998c3212cfa4f04c535deaebe47b))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.28.0 ([#808](https://github.com/descope/go-sdk/issues/808)) ([474437b](https://github.com/descope/go-sdk/commit/474437bc6540cf81d2147250952bf1d65f228609))

## [1.28.0](https://github.com/descope/go-sdk/compare/v1.27.0...v1.28.0) (2026-07-21)


### Features

* expose lastSuccessTestTime on SSO settings load response ([#801](https://github.com/descope/go-sdk/issues/801)) ([c5eb3bb](https://github.com/descope/go-sdk/commit/c5eb3bbf900ad02db5144caddcf3c5858ec0b330))
* expose source on external Group (scim vs jit) ([#802](https://github.com/descope/go-sdk/issues/802)) ([6b126d3](https://github.com/descope/go-sdk/commit/6b126d355df8681218b78c198f9d334608946d90))
* support scope claim mapping for inbound apps ([#807](https://github.com/descope/go-sdk/issues/807)) ([a1710b8](https://github.com/descope/go-sdk/commit/a1710b8db7799b29b38562418b99199578234492))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.27.0 ([#799](https://github.com/descope/go-sdk/issues/799)) ([f8a29c4](https://github.com/descope/go-sdk/commit/f8a29c41f26ab58fcd7e2b0e6ae4edfec180bcfa))
* **deps:** update module github.com/lestrrat-go/jwx/v2 to v2.1.7 ([#806](https://github.com/descope/go-sdk/issues/806)) ([516de1a](https://github.com/descope/go-sdk/commit/516de1a41516287e285dd5f157a1f25330cdbd90))

## [1.27.0](https://github.com/descope/go-sdk/compare/v1.26.0...v1.27.0) (2026-07-12)


### Features

* **fga:** abac info support for authzcache ([#780](https://github.com/descope/go-sdk/issues/780)) ([e768507](https://github.com/descope/go-sdk/commit/e7685071d0dd0710a291b010895e5267deb79554))
* **mgmt:** add access key, user, and third-party batch & recovery endpoints ([#790](https://github.com/descope/go-sdk/issues/790)) ([eb19bb0](https://github.com/descope/go-sdk/commit/eb19bb0e06fbcdfc8fc54a35f012bdf93984137d))
* **mgmt:** add batch permission and role management endpoints ([#789](https://github.com/descope/go-sdk/issues/789)) ([d69d144](https://github.com/descope/go-sdk/commit/d69d144a40db64bb4492e4b728d11ea04671f129))
* **mgmt:** add JWT template management API ([#791](https://github.com/descope/go-sdk/issues/791)) ([88beff9](https://github.com/descope/go-sdk/commit/88beff9a3b584e8a17e468474eede6dc2368e307))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.26.0 ([#787](https://github.com/descope/go-sdk/issues/787)) ([33258c3](https://github.com/descope/go-sdk/commit/33258c3b1ab0d33ab8b642e26699cee928beab15))
* **mgmt:** send templateId and templateOptions in InviteBatch request ([#797](https://github.com/descope/go-sdk/issues/797)) ([c524e13](https://github.com/descope/go-sdk/commit/c524e13cc8c1ae21b7783a4d737e97fe6a4d2d5a))

## [1.26.0](https://github.com/descope/go-sdk/compare/v1.25.0...v1.26.0) (2026-06-28)


### Features

* **mgmt:** add engine management API ([#786](https://github.com/descope/go-sdk/issues/786)) ([0494397](https://github.com/descope/go-sdk/commit/049439759bd8209e83797c4748c04f3d3723d463))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.25.0 ([#784](https://github.com/descope/go-sdk/issues/784)) ([f1cdb0d](https://github.com/descope/go-sdk/commit/f1cdb0ddf3d84f37c8a102ab4304a7fee2ed52b8))

## [1.25.0](https://github.com/descope/go-sdk/compare/v1.24.0...v1.25.0) (2026-06-28)


### Features

* **outbound:** add token/api-key upload, connection-status list, tenant fetches ([#781](https://github.com/descope/go-sdk/issues/781)) ([4d9da25](https://github.com/descope/go-sdk/commit/4d9da25d971f3857c6be05fdb2e63696b7cd2c8c))
* **webauthn:** add mfa option to passkey enrollment (update device) ([#782](https://github.com/descope/go-sdk/issues/782)) ([3906390](https://github.com/descope/go-sdk/commit/3906390be7e8ab3f867f111cd10e77184c61e4dc))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.24.0 ([#776](https://github.com/descope/go-sdk/issues/776)) ([e47b022](https://github.com/descope/go-sdk/commit/e47b022fa1085db6e6a61ed99d16a9b2ca00d8d2))

## [1.24.0](https://github.com/descope/go-sdk/compare/v1.23.0...v1.24.0) (2026-06-22)


### Features

* **http:** also retry on transient status code 520 ([#775](https://github.com/descope/go-sdk/issues/775)) ([403ad61](https://github.com/descope/go-sdk/commit/403ad6165b0d581d578cfea51c1ad9f5b39560f0))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.23.0 ([#773](https://github.com/descope/go-sdk/issues/773)) ([6559106](https://github.com/descope/go-sdk/commit/655910643b3bbe0b7031658f43bb115799eec038))

## [1.23.0](https://github.com/descope/go-sdk/compare/v1.22.0...v1.23.0) (2026-06-20)


### Features

* **otp:** add MFA option to OTP update phone/email ([#772](https://github.com/descope/go-sdk/issues/772)) ([dc36a25](https://github.com/descope/go-sdk/commit/dc36a257b9ed8f336fe0dde753a6ef8c3d4b2a1e))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.22.0 ([#770](https://github.com/descope/go-sdk/issues/770)) ([9e63c56](https://github.com/descope/go-sdk/commit/9e63c56da318db6918ea63eea1c72c714f40a888))

## [1.22.0](https://github.com/descope/go-sdk/compare/v1.21.0...v1.22.0) (2026-06-18)


### Features

* add SSO OIDC dedicated client config, secret get/rotate, and force-PKCE ([#759](https://github.com/descope/go-sdk/issues/759)) ([84d1056](https://github.com/descope/go-sdk/commit/84d105604d567629f811c2e46e2951a275d81395))
* **tenant:** bind a real user to GenerateSSOConfigurationLink for correct audit actor ([#769](https://github.com/descope/go-sdk/issues/769)) ([af00fa5](https://github.com/descope/go-sdk/commit/af00fa501761eb8ab04d207a2b7276c443da450c))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.21.0 ([#766](https://github.com/descope/go-sdk/issues/766)) ([3920559](https://github.com/descope/go-sdk/commit/39205593f57ce2bcaca325e1cdd57eeb21f2d76c))

## [1.21.0](https://github.com/descope/go-sdk/compare/v1.20.0...v1.21.0) (2026-06-12)


### Features

* add DPoP Proof Validation (RFC 9449) ([#737](https://github.com/descope/go-sdk/issues/737)) ([11a3361](https://github.com/descope/go-sdk/commit/11a3361fffd9f008583f330e93c63b3a7f518e8b))
* add new passkey management APIs ([#751](https://github.com/descope/go-sdk/issues/751)) ([781ae78](https://github.com/descope/go-sdk/commit/781ae7800fa89577f2a9d81242344beb8a7698a8))
* **mgmt:** add ReplyAllowedCallbacks to WS-Fed application request ([#755](https://github.com/descope/go-sdk/issues/755)) ([0f05b50](https://github.com/descope/go-sdk/commit/0f05b501a465db2621c4cd373c35655489a655c9))
* **security:** dpop JTI replay protection ([#757](https://github.com/descope/go-sdk/issues/757)) ([9423f21](https://github.com/descope/go-sdk/commit/9423f217e12eaac40c2cf3fcf565f1e38be76940))
* **sso:** add IdP entityId to ConfigureSAMLSettingsByMetadata ([#764](https://github.com/descope/go-sdk/issues/764)) ([78c5891](https://github.com/descope/go-sdk/commit/78c5891b0cea74abe589335ed573a91ba57280e6))
* **user:** add locale option to invite and invite-batch ([#758](https://github.com/descope/go-sdk/issues/758)) ([5537f8c](https://github.com/descope/go-sdk/commit/5537f8ceaea43d4a7b089a8ba5e6c7cfaa7aff7f))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.20.0 ([#749](https://github.com/descope/go-sdk/issues/749)) ([08119bd](https://github.com/descope/go-sdk/commit/08119bd686e0d55e296a382b23d7b0ae7aaa9af1))
* **deps:** update module github.com/gin-gonic/gin to v1.12.0 ([#715](https://github.com/descope/go-sdk/issues/715)) ([5452d07](https://github.com/descope/go-sdk/commit/5452d07ffc023b7f9f48d82811b4ac81c862e9b7))

## [1.20.0](https://github.com/descope/go-sdk/compare/v1.19.0...v1.20.0) (2026-05-14)


### Features

* update license handshake to use rateLimitTier ([#692](https://github.com/descope/go-sdk/issues/692)) ([eaee953](https://github.com/descope/go-sdk/commit/eaee953029cbb0c1579f0311bef265bad2cc87bd))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.19.0 ([#746](https://github.com/descope/go-sdk/issues/746)) ([91cb456](https://github.com/descope/go-sdk/commit/91cb45671d6d95025862e8c4a2856411e8331db7))

## [1.19.0](https://github.com/descope/go-sdk/compare/v1.18.0...v1.19.0) (2026-05-11)


### Features

* add UpdateWithID and DeleteWithID for roles and permissions ([#740](https://github.com/descope/go-sdk/issues/740)) ([3586dc6](https://github.com/descope/go-sdk/commit/3586dc6cd225b5a393d11534b5eb65412a3692d9))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.18.0 ([#744](https://github.com/descope/go-sdk/issues/744)) ([f35b1a8](https://github.com/descope/go-sdk/commit/f35b1a8cbabf647190b0049be353a033f3574a8d))

## [1.18.0](https://github.com/descope/go-sdk/compare/v1.17.0...v1.18.0) (2026-05-09)


### Features

* add TenantUserIsolation support with TenantID in auth options ([#736](https://github.com/descope/go-sdk/issues/736)) ([1e1ef92](https://github.com/descope/go-sdk/commit/1e1ef9279a67d73b22fd37222b113dc09a1154d2))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.17.0 ([#734](https://github.com/descope/go-sdk/issues/734)) ([1245b29](https://github.com/descope/go-sdk/commit/1245b297c94c80178b5d254227733547ccde3ebc))

## [1.17.0](https://github.com/descope/go-sdk/compare/v1.16.0...v1.17.0) (2026-04-20)


### Features

* add IDPResponse to AuthenticationInfo for SSO exchange ([#733](https://github.com/descope/go-sdk/issues/733)) ([fdf2e9a](https://github.com/descope/go-sdk/commit/fdf2e9ad29cd49335e561a5f2659d5b8464a81b1))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.16.0 ([#730](https://github.com/descope/go-sdk/issues/730)) ([c3b476d](https://github.com/descope/go-sdk/commit/c3b476df0dd5222f5a66c1f9f999570c92913ca3))

## [1.16.0](https://github.com/descope/go-sdk/compare/v1.15.0...v1.16.0) (2026-04-19)


### Features

* **fga:** add CheckWithContext for ABAC/CEL evaluation ([#729](https://github.com/descope/go-sdk/issues/729)) ([55ccf7c](https://github.com/descope/go-sdk/commit/55ccf7c32f2071f96e7ab4ea08d34159511025fa))
* **sso:** add WS-Fed SSO application management ([#727](https://github.com/descope/go-sdk/issues/727)) ([4544ea8](https://github.com/descope/go-sdk/commit/4544ea81bae18132bd8de48bd68bde3784904022))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.15.0 ([#725](https://github.com/descope/go-sdk/issues/725)) ([b64cdd1](https://github.com/descope/go-sdk/commit/b64cdd1197b7546e964256cb5e054a821c444646))

## [1.15.0](https://github.com/descope/go-sdk/compare/v1.14.0...v1.15.0) (2026-04-04)


### Features

* **user:** support userId in Invite and InviteBatch ([#713](https://github.com/descope/go-sdk/issues/713)) ([27fe5bc](https://github.com/descope/go-sdk/commit/27fe5bc712cd58ee7bbfafeea6f805f3839deb52))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.14.0 ([#718](https://github.com/descope/go-sdk/issues/718)) ([9c0a3e3](https://github.com/descope/go-sdk/commit/9c0a3e3762198bca53cc16d66ca72b901d44e0ed))

## [1.14.0](https://github.com/descope/go-sdk/compare/v1.13.0...v1.14.0) (2026-03-22)


### Features

* **http:** retry requests on transient error status codes ([#717](https://github.com/descope/go-sdk/issues/717)) ([71677c7](https://github.com/descope/go-sdk/commit/71677c72da6d64e1cfc4349d92ec1bd749f1dc94))
* **sso-app:** add default signature method ([#712](https://github.com/descope/go-sdk/issues/712)) ([9e27984](https://github.com/descope/go-sdk/commit/9e279846d1f34ea40c066d405ac3db7862e16721))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.13.0 ([#709](https://github.com/descope/go-sdk/issues/709)) ([9ff4a2d](https://github.com/descope/go-sdk/commit/9ff4a2db6fb1542af1bf813d4c67e8012ba247c9))

## [1.13.0](https://github.com/descope/go-sdk/compare/v1.12.0...v1.13.0) (2026-03-12)


### Features

* add lists exclude option in project import ([#706](https://github.com/descope/go-sdk/issues/706)) ([817111f](https://github.com/descope/go-sdk/commit/817111fb1cd2bd6c54a182d9b5f84d4833a58531))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.12.0 ([#704](https://github.com/descope/go-sdk/issues/704)) ([d5a5777](https://github.com/descope/go-sdk/commit/d5a5777fa461e85d7bbb9e9945942546b57f162f))

## [1.12.0](https://github.com/descope/go-sdk/compare/v1.11.0...v1.12.0) (2026-03-10)


### Features

* support additional logind ids on user patch request ([#703](https://github.com/descope/go-sdk/issues/703)) ([12cc236](https://github.com/descope/go-sdk/commit/12cc236f673efaae18008ff2b1bb592f104b43a7))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.11.0 ([#699](https://github.com/descope/go-sdk/issues/699)) ([396305a](https://github.com/descope/go-sdk/commit/396305afb28c9251715bcb8f646fc6eb4bfec76d))

## [1.11.0](https://github.com/descope/go-sdk/compare/v1.10.0...v1.11.0) (2026-02-26)


### Features

* **lists:** text crud ([a795d7d](https://github.com/descope/go-sdk/commit/a795d7df7e326c676a53682d0488b2038380e41a))
* **lists:** text crud ([a795d7d](https://github.com/descope/go-sdk/commit/a795d7df7e326c676a53682d0488b2038380e41a))
* refresh session with a writer and a given token ([#698](https://github.com/descope/go-sdk/issues/698)) ([a28b400](https://github.com/descope/go-sdk/commit/a28b400229aa0c680a2089b6d39cf34dd13e57e0))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.10.0 ([#695](https://github.com/descope/go-sdk/issues/695)) ([4534208](https://github.com/descope/go-sdk/commit/4534208cbeb61c33362c6d8fe5ac2e7bae94066f))

## [1.10.0](https://github.com/descope/go-sdk/compare/v1.9.0...v1.10.0) (2026-02-25)


### Features

* **authz:** route WhoCanAccess and WhatCanTargetAccess through FGA cache ([#689](https://github.com/descope/go-sdk/issues/689)) ([f6a1dc1](https://github.com/descope/go-sdk/commit/f6a1dc110109b09da9df4d53b9f31923fdda04c5))
* **lists:** add crud support ([#693](https://github.com/descope/go-sdk/issues/693)) ([1034c32](https://github.com/descope/go-sdk/commit/1034c327b613a8b75133f4c27321464b2197507f))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.9.0 ([#683](https://github.com/descope/go-sdk/issues/683)) ([3ca81e8](https://github.com/descope/go-sdk/commit/3ca81e822bc91e7323985afc5cec9e30af9cc773))
* project snapshot import exclude list ([e7f2a2e](https://github.com/descope/go-sdk/commit/e7f2a2eec631c6ec9c23b0951d508bff50065148))

## [1.9.0](https://github.com/descope/go-sdk/compare/v1.8.0...v1.9.0) (2026-02-17)


### Features

* add license handshake and header injection ([#681](https://github.com/descope/go-sdk/issues/681)) ([1e5c653](https://github.com/descope/go-sdk/commit/1e5c6532db410c267f59a2130cfa12673ca0a3c9))
* custom attributes for third party app [#682](https://github.com/descope/go-sdk/issues/682) ([89f234d](https://github.com/descope/go-sdk/commit/89f234d30b67cdaef67521d98cbd77c464e2ac94))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.8.0 ([#676](https://github.com/descope/go-sdk/issues/676)) ([c5abbff](https://github.com/descope/go-sdk/commit/c5abbff9f02883c709f156d55b4b788a043341c8))

## [1.8.0](https://github.com/descope/go-sdk/compare/v1.7.0...v1.8.0) (2026-02-03)


### Features

* added jwt leeway ([#675](https://github.com/descope/go-sdk/issues/675)) ([c6b7b43](https://github.com/descope/go-sdk/commit/c6b7b43d802d29fceb6f40dc21a6cb5a27e2d970))


### Bug Fixes

* **deps:** update module github.com/descope/go-sdk to v1.7.0 ([#669](https://github.com/descope/go-sdk/issues/669)) ([c0a03f4](https://github.com/descope/go-sdk/commit/c0a03f46f32a595609d992d85e6bd7a02ed554b4))

## [1.7.0](https://github.com/descope/go-sdk/compare/v1.6.23...v1.7.0) (2026-01-19)


### Features

* access key custom attributes CRUD ([4b517c1](https://github.com/descope/go-sdk/commit/4b517c126370f469c78bf74f7aa146cd28c449e4))


### Bug Fixes

* add group priority support ([#665](https://github.com/descope/go-sdk/issues/665)) ([b5b0d4a](https://github.com/descope/go-sdk/commit/b5b0d4a8eec884a304a0d3bda75cc0c74e71f3e7))
* **deps:** update module github.com/descope/go-sdk to v1.6.23 ([#658](https://github.com/descope/go-sdk/issues/658)) ([0103c15](https://github.com/descope/go-sdk/commit/0103c155cf5dc9669ec52703a19b57f0179baf9b))
* recalculate SSO Mappings ([213a6cf](https://github.com/descope/go-sdk/commit/213a6cf53003c9f2c67539e6c565dd02737ffb28))
