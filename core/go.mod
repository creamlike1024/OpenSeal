module github.com/creamlike1024/openseal/core

go 1.27.4

replace github.com/creamlike1024/go-ccid => ../third_party/go-ccid

require (
	github.com/ProtonMail/go-crypto v1.5.2
	github.com/ProtonMail/gopenpgp/v3 v3.5.2
	github.com/creamlike1024/go-ccid v0.0.0-00010101000000-000000000000
	golang.org/x/mobile v0.0.0-20261117202452-47699113848a
)

require (
	github.com/cloudflare/circl v1.6.3 // indirect
	github.com/stretchr/testify v1.11.1 // indirect
	golang.org/x/crypto v0.41.0 // indirect
	golang.org/x/mod v0.43.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
	golang.org/x/tools v0.53.0 // indirect
)

replace github.com/ProtonMail/go-crypto => ../third_party/go-crypto
