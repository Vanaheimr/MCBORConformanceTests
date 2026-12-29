module github.com/Vanaheimr/MCBORConformanceTests/runners/go

go 1.26.0

require (
	github.com/Vanaheimr/COSE.GO v0.0.0
	github.com/Vanaheimr/MetrologicalCBOR.GO v0.0.0
)

require (
	github.com/cloudflare/circl v1.6.5 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

replace (
	github.com/Vanaheimr/COSE.GO => ../../libs/COSE.GO
	github.com/Vanaheimr/MetrologicalCBOR.GO => ../../libs/MetrologicalCBOR.GO
)
