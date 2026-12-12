resource "vault_pki_secret_backend_root_cert" "mesh" {
  backend     = "pki"
  type        = "internal"
  common_name = "mesh root"
  key_type    = "ec"
  key_bits    = 256
  ttl         = "87600h"
}

resource "vault_pki_secret_backend_role" "svc" {
  backend    = "pki_int"
  name       = "svc"
  max_ttl    = "2160h"
  issuer_ref = "default"
  key_type   = "ec"
}
