// Package chromeroots embeds the Chrome Root Store files from
// net/data/ssl/chrome_root_store in the Chromium tree, at the commit pinned
// in SOURCE. scripts/rootstore.sh fetches and verifies them; nothing is
// fetched at run time.
package chromeroots

import _ "embed"

//go:embed root_store.certs
var Certs []byte

//go:embed root_store.textproto
var Textproto []byte
