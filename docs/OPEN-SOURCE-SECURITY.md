# JULYSES transparency and security model

JULYSES follows Kerckhoffs' principle: security must not depend on secrecy of source code, algorithms, protocol descriptions, file formats, or API contracts. Secret values remain secret: master keys, private keys, credentials, tokens, and user data.

Publish and version:

- source code and dependency manifests;
- cryptographic algorithm and parameter choices;
- wire and storage format specifications;
- threat model and security assumptions;
- test vectors, regression tests, fuzz targets, and CI workflows;
- release checksums, SBOMs, and audit reports when available.

Do not publish:

- production key material, credentials, signing private keys, or real user data;
- private vulnerability details before coordinated disclosure;
- internal deployment secrets.

Obfuscation and proprietary protocol details are not security controls. Commercial value may come from support, integration, managed compliance evidence, and independently assessed distributions without hiding the security design.
