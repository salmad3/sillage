# Signing the desktop builds

Run [Sign desktop builds](https://github.com/salmad3/sillage/actions/workflows/sign.yml) on `main`. The default **check** runs without signing credentials. Use it before setting up either provider or after a packaging change.

```sh
gh workflow run sign.yml --ref main -f target=check
```

| Target | Result |
| --- | --- |
| `check` | Rehearses packaging and checksum verification for all three downloads |
| `macos` | Signs and notarizes the universal app |
| `windows` | Signs the x64 and ARM64 workbenches |
| `both` | Produces a release set once both platforms pass verification |

Each run [builds and tests](../.github/workflows/ci.yml) the revision selected at dispatch. The [signing jobs](../.github/workflows/sign.yml) take their inputs from that run. For Windows signing, the build skips the Zeek and vcpkg caches and compiles the analyzer from source. Allow about an hour for that build.

Keep the two [GitHub environments](https://github.com/salmad3/sillage/settings/environments) restricted to the `main` branch with a required reviewer. Before approving a job, check its commit, workflow changes and test results. A maintainer who starts a run can also approve it. Keep private keys and passwords out of the checkout, logs and issue reports.

## Apple Developer ID

1. [Enroll in the Apple Developer Program](https://developer.apple.com/help/account/membership/program-enrollment/). Record the Team ID from the membership details.
2. Create a [Developer ID Application certificate](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/). In Keychain Access, export the certificate and its private key together as a password-protected `.p12`.
3. Create a dedicated [App Store Connect team API key](https://developer.apple.com/documentation/appstoreconnectapi/creating-api-keys-for-app-store-connect-api) for notarization. Save the `.p8` file securely at creation. Record the key ID and issuer ID.
4. In `macos-signing`, add the environment variables `APPLE_TEAM_ID`, `APPLE_API_KEY_ID` and `APPLE_API_ISSUER_ID`. Store the two files and the export password as environment secrets.

Set `P12_PATH` and `P8_PATH` to the files outside the checkout. Run these commands in the repository on a Mac. The GitHub CLI prompts for the export password.

```sh
set -o pipefail
base64 < "$P12_PATH" | tr -d '\n' | gh secret set APPLE_DEVELOPER_ID_P12_BASE64 --env macos-signing
base64 < "$P8_PATH" | tr -d '\n' | gh secret set APPLE_API_KEY_BASE64 --env macos-signing
gh secret set APPLE_DEVELOPER_ID_PASSWORD --env macos-signing
```

The [Mac helper](../scripts/sign_macos.py) checks the resources against the checkout and verifies the ad hoc signature on both architectures. It imports one identity into a temporary keychain, signs with the hardened runtime and a secure timestamp, then deletes the keychain. It submits the app to [Apple’s notary service](https://developer.apple.com/documentation/security/customizing-the-notarization-workflow). After acceptance it staples the ticket and builds a ZIP with Precision alongside the app. The runner extracts that ZIP and checks the signer, both architectures, the ticket and Gatekeeper.

If Apple rejects a submission, use the submission ID from the run to retrieve the notary log. Keep the log private. A timeout or failed assessment stops the job.

## Microsoft Artifact Signing

Check [Public Trust eligibility and billing requirements](https://learn.microsoft.com/en-us/azure/artifact-signing/quickstart) before creating a paid resource. Individual validation requires a US or Canadian developer and an Individual billing account with matching legal name and address. Microsoft lists eligible regions for organizations separately. Review the certificate subject preview carefully. It identifies the publisher to everyone who downloads the app.

1. Register `Microsoft.CodeSigning` in the Azure subscription. Create an Artifact Signing account and give the person completing validation the **Artifact Signing Identity Verifier** role. Complete identity validation and create a **Public Trust** certificate profile.
2. Register a dedicated Microsoft Entra application. Grant its service principal the [Artifact Signing Certificate Profile Signer role](https://learn.microsoft.com/en-us/azure/artifact-signing/concept-resources-roles) at the scope of that one profile.
3. Add a [federated credential](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation-create-trust) to the application. Use the exact values below. The Windows job exchanges its GitHub identity for a short-lived Azure token. Leave the application without a client secret.

| Field | Value |
| --- | --- |
| Issuer | `https://token.actions.githubusercontent.com` |
| Audience | `api://AzureADTokenExchange` |
| Subject | `repo:salmad3@25497083/sillage@1504940839:environment:windows-signing` |

GitHub includes [immutable owner and repository IDs](https://docs.github.com/en/actions/reference/security/oidc) in this repository’s subject. To check the prefix after a rename or transfer, run `gh api repos/{owner}/{repo}/actions/oidc/customization/sub --jq .sub_claim_prefix` from the checkout.

Set these variables in `windows-signing`.

| Variable | Value |
| --- | --- |
| `AZURE_TENANT_ID` | Directory ID |
| `AZURE_CLIENT_ID` | Application ID of the federated application |
| `AZURE_SUBSCRIPTION_ID` | Subscription containing the signing account |
| `AZURE_SIGNING_ENDPOINT` | Regional account URL, such as `https://eus.codesigning.azure.net`, without a trailing slash |
| `AZURE_SIGNING_ACCOUNT` | Artifact Signing account name |
| `AZURE_CERTIFICATE_PROFILE` | Public Trust profile name |
| `WINDOWS_PUBLISHER` | Full expected certificate subject in the format Windows reports in `SignerCertificate.Subject`, including all fields and spacing |

The [Windows helper](../scripts/sign_windows.py) selects `Sillage.exe`, `SiteInspector.exe`, `sillage.com` and the Sillage build of `zeek.exe` from each ZIP. The [Microsoft action](https://github.com/Azure/artifact-signing-action) signs those files with SHA-256 and requests RFC 3161 timestamps. The helper updates Zeek’s entry in `Packet Lab/Zeek/files.json` and checks that the other files, including vendor signatures, stayed byte-for-byte identical.

[SignTool and PowerShell](../scripts/verify_windows.ps1) verify the packaged files, including their timestamps and exact publisher. During a rehearsal they reject the unsigned executables, accept the signed Python runtime and reject a partial publisher name. The runtime stays outside the signing directory.

## Publishing

Before dispatch, choose a new version in [VERSION](../VERSION) and update the [download links](../README.md) and [installation guide](guide.md). Keep previously published downloads intact.

Download the `Sillage-signed-<version>` artifact from the successful run into an empty directory. The intermediate signed artifacts expire after one day. The final set stays available for 14 days. The workflow has read-only repository access and leaves GitHub Releases untouched.

```sh
gh run download "$RUN_ID" --name "Sillage-signed-$(cat VERSION)" --dir release/downloads
(cd release/downloads && shasum -a 256 -c SHA256SUMS)
```

Test the downloads on each target platform. Tag the exact revision that passed verification. Attach the ZIPs and `SHA256SUMS` from the same run. Describe signing separately for each platform.
