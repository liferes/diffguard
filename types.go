package main

type Severity string

const (
	SevFail Severity = "FAIL"
	SevWarn Severity = "WARN"
)

type Category string

const (
	CatSecret         Category = "secret"
	CatPersonalPath   Category = "personal_path"
	CatHallucinated   Category = "hallucinated_pkg"
	CatSlop           Category = "slop"
	CatDebug          Category = "debug"
	CatRegistryNotice Category = "registry_notice"
)

type Finding struct {
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Severity Severity `json:"severity"`
	Category Category `json:"category"`
	Rule     string   `json:"rule"`
	Message  string   `json:"message"`
	Snippet  string   `json:"snippet,omitempty"`
}

type Summary struct {
	FilesScanned int `json:"files_scanned"`
	LinesAdded   int `json:"lines_added"`
	FailCount    int `json:"fail_count"`
	WarnCount    int `json:"warn_count"`
}

type Report struct {
	Version  string    `json:"version"`
	Mode     string    `json:"mode"`
	Strict   bool      `json:"strict"`
	Offline  bool      `json:"offline"`
	Summary  Summary   `json:"summary"`
	Findings []Finding `json:"findings"`
	ExitCode int       `json:"exit_code"`
}

type DiffLine struct {
	File string
	Line int
	Text string
}
