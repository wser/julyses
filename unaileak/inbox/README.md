# Unaileak source archive inbox

Upload the verified source archive to this directory using the GitHub web interface.

**Required filename**

`Unaileak-ASAAI-Web-v0.10.4-dev-source.zip`

**Expected SHA-256**

`d2233ac1f306f33f1526f45e21b056f59e3c480f3482b5f8e8732f459295cf06`

The archive is approximately 218 KiB, comfortably below GitHub's 25 MiB browser-upload limit. The Unaileak workflow will verify the checksum, validate the archive paths, extract the source into the runner workspace, and then run the Go validation pipeline.

Do not upload credentials, signing keys, real customer data, confidential documents, or production secrets. This repository is public.

After upload, check the Actions run named **Unaileak CI**. A successful archive verification only means the archive was accepted; the Go tests, vulnerability scan, fuzz checks, cross-builds and SBOM steps must also pass before considering the source validated.
