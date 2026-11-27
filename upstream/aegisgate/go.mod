module github.com/aegisgatesecurity/aegisgate

go 1.27.4

require (
	github.com/aegisgatesecurity/aegisgate-platform v0.0.0
	github.com/aegisgatesecurity/aegisgate/pkg/resilience v0.0.0
	github.com/google/uuid v1.6.0
	github.com/prometheus/client_golang v1.25.0
	github.com/stretchr/testify v1.12.1
	github.com/yalue/onnxruntime_go v1.36.0
	golang.org/x/crypto v0.58.0
	golang.org/x/net v0.62.0
	golang.org/x/oauth2 v0.38.0
	golang.org/x/text v0.43.0
	google.golang.org/grpc v1.86.0-dev
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.3.1 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/pgx/v5 v5.13.0 // indirect
	github.com/jackc/puddle/v2 v2.2.3 // indirect
	github.com/kr/text v0.2.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/prometheus/client_model v0.6.3 // indirect
	github.com/prometheus/common v0.72.0 // indirect
	github.com/prometheus/procfs v0.22.0 // indirect
	github.com/rogpeppe/go-internal v1.16.0 // indirect
	go.yaml.in/yaml/v3 v3.0.5 // indirect
	golang.org/x/sync v0.24.0 // indirect
	golang.org/x/sys v0.49.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260928230214-8a89bd6388cc // indirect
	google.golang.org/protobuf v1.36.12 // indirect
)

replace github.com/aegisgatesecurity/aegisgate/pkg/core/license => ./pkg/core/license

replace github.com/aegisgatesecurity/aegisgate/pkg/resilience => ./pkg/resilience

replace github.com/aegisgatesecurity/aegisgate/pkg/core => ./pkg/core

replace github.com/aegisgatesecurity/aegisgate/pkg/middleware => ./pkg/middleware

replace github.com/aegisgatesecurity/aegisgate/pkg/proxy => ./pkg/proxy

replace github.com/aegisgatesecurity/aegisgate/pkg/grpc => ./pkg/grpc

replace github.com/aegisgatesecurity/aegisgate/pkg/dashboard => ./pkg/dashboard

replace github.com/aegisgatesecurity/aegisgate/pkg/crypto/enhanced => ./pkg/crypto/enhanced

replace github.com/aegisgatesecurity/aegisgate/pkg/tls => ./pkg/tls

replace github.com/aegisgatesecurity/aegisgate/pkg/siem => ./pkg/siem

replace github.com/aegisgatesecurity/aegisgate-platform => ../../

// ONNX Runtime Go binding — upstream repo pulled by maintainer (2026-11-24).
// Vendored locally in the platform module at ./upstream/onnxruntime_go.
// When building upstream/aegisgate standalone, use a local replace or run from platform.
replace github.com/yalue/onnxruntime_go => ../onnxruntime_go
