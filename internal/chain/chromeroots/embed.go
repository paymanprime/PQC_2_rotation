// Package chromeroots embeds the Chrome Root Store files fetched by CI from
// net/data/ssl/chrome_root_store in the Chromium tree at a pinned commit.
package chromeroots

import _ "embed"

//go:embed root_store.certs
var Certs []byte

//go:embed root_store.textproto
var Textproto []byte
