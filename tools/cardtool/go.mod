module github.com/creamlike1024/openseal/tools/cardtool

go 1.27.4

replace (
	github.com/ProtonMail/go-crypto => ../../third_party/go-crypto
	github.com/creamlike1024/go-ccid => ../../third_party/go-ccid
	github.com/creamlike1024/openseal/core => ../../core
)

require (
	github.com/creamlike1024/openseal/core v0.0.0
	github.com/ebfe/scard v0.0.0-20241214075232-7af069cabc25
)

require (
	github.com/ProtonMail/go-crypto v1.5.2 // indirect
	github.com/ProtonMail/gopenpgp/v3 v3.5.2 // indirect
	github.com/cloudflare/circl v1.6.3 // indirect
	golang.org/x/crypto v0.41.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
