// Package sdk identifies outbound requests from the middleware and API client.
package sdk

import "net/http"

func SetHeader(req *http.Request) {
	req.Header.Set("X-Klock-SDK", "klock-go/0.1.0")
}
