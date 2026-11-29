# JULYSES ASAAI — upstream source archive intake

Upload the verified upstream Unaileak source archive to this temporary intake directory using the GitHub web interface.

**Required filename**

`Unaileak-ASAAI-Web-v0.10.4-dev-source.zip`

**Expected SHA-256**

`d2233ac1f306f33f1526f45e21b056f59e3c480f3482b5f8e8732f459295cf06`

The archive is approximately 218 KiB, comfortably below GitHub's 25 MiB browser-upload limit. The current workflow will verify the checksum, validate archive paths, extract the source into the runner workspace, and run the Go validation pipeline when the module is present.

Do not upload credentials, signing keys, real customer data, confidential documents or production secrets. This repository is public.

After upload, check the Actions run named **JULYSES ASAAI CI**. Archive verification only confirms the source package's identity and integrity; Go tests, vulnerability scans, fuzz checks, cross-builds and SBOM steps must also pass before considering the candidate validated.

The directory and workflow path are temporary staging names. The intended canonical product location is `products/asai/`.
