package domain

import "slices"

// Service is a service of Kumi that calls another one as itself (ADR 42 section 3). Its name is the id of its app in the
// platform tenant and the <name> of its kumi_caller, service:<name>.
type Service struct {
	Name        string
	DisplayName string
}

// ServiceKanri applies the state of tenants.
const ServiceKanri = "kanri"

var services = []Service{{Name: ServiceKanri, DisplayName: "Kanri"}}

// ListServices answers every service a contract may name in its callers and an installation may configure.
func ListServices() []Service { return slices.Clone(services) }

func IsKnownService(name string) bool {
	return slices.ContainsFunc(services, func(s Service) bool { return s.Name == name })
}
