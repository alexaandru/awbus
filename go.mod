module github.com/alexaandru/awbus

go 1.27.5

// Creds.load fails on any profile with a text-form SessionTTL/SkewPad (e.g. "1h0m0s", the format every profile written before this used).
retract v1.3.0

require (
	github.com/alexaandru/confetti v1.6.3
	github.com/aws/aws-sdk-go-v2 v1.50.0
	github.com/aws/aws-sdk-go-v2/config v1.34.0
	github.com/aws/aws-sdk-go-v2/service/cognitoidentityprovider v1.82.0
	github.com/aws/aws-sdk-go-v2/service/iam v1.72.0
	github.com/aws/aws-sdk-go-v2/service/sts v1.57.0
	github.com/pquerna/otp v1.5.0
	github.com/zalando/go-keyring v0.2.9
	golang.org/x/term v0.49.0
)

require (
	github.com/aws/aws-sdk-go-v2/credentials v1.22.0 // indirect
	github.com/aws/aws-sdk-go-v2/feature/ec2/imds v1.20.14 // indirect
	github.com/aws/aws-sdk-go-v2/internal/configsources v1.5.17 // indirect
	github.com/aws/aws-sdk-go-v2/internal/endpoints/v2 v2.8.17 // indirect
	github.com/aws/aws-sdk-go-v2/internal/v4a v1.5.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/accept-encoding v1.13.29 // indirect
	github.com/aws/aws-sdk-go-v2/service/internal/presigned-url v1.14.17 // indirect
	github.com/aws/aws-sdk-go-v2/service/signin v1.16.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssm v1.86.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/sso v1.41.0 // indirect
	github.com/aws/aws-sdk-go-v2/service/ssooidc v1.46.0 // indirect
	github.com/aws/smithy-go v1.31.0 // indirect
	github.com/boombuler/barcode v1.1.1 // indirect
	github.com/danieljoos/wincred v1.2.3 // indirect
	github.com/godbus/dbus/v5 v5.2.4 // indirect
	golang.org/x/sys v0.51.0 // indirect
)
