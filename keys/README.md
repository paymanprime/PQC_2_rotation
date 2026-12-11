# Release signing key

Each release of the `autopilot` command-line tool carries `SHA256SUMS`
signed two ways: with ML-DSA-65 (FIPS 204) by a key held in AWS KMS, and
with Sigstore under the release workflow's identity. To verify a release
without trusting the download site, check the ML-DSA-65 signature with the
public key in this directory, then each file against `SHA256SUMS`:

    pip install "cryptography>=50"
    python3 scripts/release/verify_release.py keys/release-mldsa65.der \
        SHA256SUMS SHA256SUMS.mldsa65 autopilot-v0.1.0-linux-amd64

and, if you use Sigstore:

    cosign verify-blob --bundle SHA256SUMS.sigstore.json \
        --certificate-identity https://github.com/paymanprime/rotation_pqc/.github/workflows/release.yml@refs/tags/v0.1.0 \
        --certificate-oidc-issuer https://token.actions.githubusercontent.com SHA256SUMS

`release-mldsa65.der` is the DER SubjectPublicKeyInfo that KMS
`GetPublicKey` returns for `alias/autopilot-release-mldsa65` (created by
`deploy/terraform/images`). It is added here, in a reviewed commit, after
the key is created:

    aws kms get-public-key --key-id alias/autopilot-release-mldsa65 \
        --query PublicKey --output text | base64 -d > keys/release-mldsa65.der

The release workflow refuses to publish if the key that signed differs from
this file. Until the file exists, no release can be published.
