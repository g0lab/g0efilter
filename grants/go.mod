// Separate module: the approval service's OIDC and JOSE libraries stay out of the
// agent. It shares the agent's grant rules through the replace below, so the relay
// can never accept an entry the agent would refuse.
module github.com/g0lab/g0efilter/grants

go 1.27.0

require (
	github.com/coreos/go-oidc/v3 v3.22.0
	github.com/g0lab/g0efilter/agent v0.0.0
	github.com/go-jose/go-jose/v4 v4.1.9
	go.yaml.in/yaml/v4 v4.0.0
	golang.org/x/oauth2 v0.38.0
	golang.org/x/sys v0.50.0
)

require (
	golang.org/x/net v0.63.0 // indirect
	golang.org/x/text v0.44.0 // indirect
)

replace github.com/g0lab/g0efilter/agent => ../agent
