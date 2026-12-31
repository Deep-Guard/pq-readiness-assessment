package node

import (
	"crypto/ecdsa"
	"crypto/ecdh"
)

var _ = ecdsa.Sign
var _ = ecdh.X25519
