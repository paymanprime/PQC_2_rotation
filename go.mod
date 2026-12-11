module github.com/paymanprime/rotation_pqc

go 1.27.0

// The probe's classical offer stands for a client without ML-KEM, which
// sends an X25519 key share. From Go 1.27, crypto/tls puts P-384 first among
// classical groups and sends its key share instead; this restores the older
// order (and makes local test servers prefer X25519, as most servers do).
godebug tlsdemote256ecc=0
