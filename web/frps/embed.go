//go:build !noweb

package frps

import (
	"embed"

	"github.com/githuBlijingai/frp-pq/assets"
)

//go:embed dist
var EmbedFS embed.FS

func init() {
	assets.Register(EmbedFS)
}
