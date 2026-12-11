# Runbook: put the GitHub App key into KMS

Two people, one RAM-backed directory, about 20 minutes. Done once per
environment, and again only if the key is rotated.

1. In the App's settings on GitHub, generate a private key. GitHub
   downloads one PEM file (`app.pem`). Do not copy it anywhere else.
2. `terraform apply` has created the key without material
   (`alias/autopilot-github-app-<env>`, RSA_2048, SIGN_VERIFY).
3. Fetch wrapping parameters (valid for 24 hours):

       aws kms get-parameters-for-import --key-id alias/autopilot-github-app-prod \
         --wrapping-algorithm RSA_AES_KEY_WRAP_SHA_256 --wrapping-key-spec RSA_4096 \
         --query '[PublicKey,ImportToken]' --output text > params.txt
       cut -f1 params.txt | base64 -d > WrappingPublicKey.der
       cut -f2 params.txt | base64 -d > ImportToken.bin

   RSA private keys must use an RSA_AES wrapping algorithm; plain
   RSAES_OAEP_SHA_256 is refused for them.
4. Wrap: `sh wrap_app_key.sh app.pem WrappingPublicKey.der material.bin`
   (PKCS#8 DER, AES-256 key wrap with padding, RSA-OAEP-SHA-256).
5. Import:

       aws kms import-key-material --key-id alias/autopilot-github-app-prod \
         --encrypted-key-material fileb://material.bin --import-token fileb://ImportToken.bin \
         --expiration-model KEY_MATERIAL_DOES_NOT_EXPIRE

6. Check that KMS holds the same key:

       aws kms get-public-key --key-id alias/autopilot-github-app-prod --query PublicKey --output text | base64 -d | sha256sum
       openssl rsa -in app.pem -pubout -outform DER | sha256sum

   The two digests must match.
7. Shred `app.pem`, `material.bin` and the parameters. The second person
   confirms, and both sign the change record.
8. Deploy the worker; the first webhook's installation token proves it.

Rotation: generate a second key on GitHub (an App may hold more than one),
import it into a new KMS key, switch `GITHUB_APP_KMS_KEY`, deploy, then
delete the old key on GitHub and schedule the old KMS key's deletion.
