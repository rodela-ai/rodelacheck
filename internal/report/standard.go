package report

const (
	StandardName      = "Rodela Post-Quantum Security Verification Catalog Standard"
	StandardVersion   = "0.1"
	StandardURL       = "https://github.com/rodela-ai/rprs-catalog/blob/main/standard/RPRS-0.1.md"
	StandardLevelsURL = StandardURL + "#7-readiness-levels"
	StandardStatusURL = StandardURL + "#41-status-semantics-and-why-classical-is-not-post-quantum"
)

type Standard struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	Reference       string `json:"reference"`
	LevelsReference string `json:"levels_reference"`
	StatusReference string `json:"status_reference"`
}

func DefaultStandard() Standard {
	return Standard{
		Name:            StandardName,
		Version:         StandardVersion,
		Reference:       StandardURL,
		LevelsReference: StandardLevelsURL,
		StatusReference: StandardStatusURL,
	}
}

func (s Standard) Label() string {
	if s.Name == "" {
		return StandardName + " " + StandardVersion
	}
	if s.Version == "" {
		return s.Name
	}
	return s.Name + " " + s.Version
}

func standardStatusReference(report Report) string {
	standard := report.Standard
	if standard.StatusReference == "" {
		standard = DefaultStandard()
	}
	return standard.StatusReference
}
