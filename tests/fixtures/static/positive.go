// Scanner input only. The fixture does not open any network connections.
package fixture

import (
	"crypto/tls"
	"crypto/x509"
)

var legacyTLS11 = &tls.Config{
	RootCAs:            x509.NewCertPool(),
	MinVersion:         tls.VersionTLS11,
	InsecureSkipVerify: true,
}
