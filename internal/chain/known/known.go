// Package known embeds the intermediate CA certificates that CAs have
// disclosed in the CCADB. The list is empty until the CCADB data usage terms
// have been reviewed for use in a public service (Stage 0 plan, Section 6.2);
// cmd/ccadb-pem builds intermediates.pem from the CCADB report, and the
// service loads it only when USE_KNOWN_INTERMEDIATES=1.
package known

import _ "embed"

//go:embed intermediates.pem
var PEM []byte
