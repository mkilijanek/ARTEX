package db

// Writer provenance (issue #248). The origin column of exploration_nodes and
// task_constraints records WHO wrote a row. The value is chosen by the server from
// the code path that performs the write, never from model-supplied tool arguments.
//
// No migration: the columns are free text. Rows written before this change used
// "human" for both direct operator input and text the main agent wrote, so a stored
// "human" is unprovable and is read as legacy_ambiguous. It is never rewritten, and
// the original value stays visible in the API.
const (
	// OriginOperator: a person wrote it directly (console/API handlers, no-LLM steering).
	OriginOperator = "operator"
	// OriginMainAgent: the main agent (a model) wrote it through its tools, possibly
	// after an operator chat message. It is a model-written delegation, not operator text.
	OriginMainAgent = "main_agent"
	// OriginOrchestrator: the cross-task orchestration agent (a model).
	OriginOrchestrator = "orchestrator"
	// OriginLegacyHuman is the pre-#248 value: operator OR main agent, unknown which.
	OriginLegacyHuman = "human"
)

// Origin trust classes returned by OriginClass.
const (
	OriginClassOperator        = "operator"
	OriginClassModel           = "model"
	OriginClassLegacyAmbiguous = "legacy_ambiguous"
	OriginClassCode            = "code" // goal decomposer / seeding written by code paths from the task text
)

// OriginClass maps a stored origin to its trust class. Anything unrecognised
// (including empty) is treated as model-written: the safe direction.
func OriginClass(origin string) string {
	switch origin {
	case OriginOperator:
		return OriginClassOperator
	case OriginLegacyHuman:
		return OriginClassLegacyAmbiguous
	case "goals", "system", "seed":
		return OriginClassCode
	default:
		return OriginClassModel
	}
}

// OriginIsOperatorAuthored reports whether text with this origin may be shown or
// enforced as the operator's own: a direct operator write or code-owned seeding from
// the task text. Model-written and legacy_ambiguous origins are not.
func OriginIsOperatorAuthored(origin string) bool {
	c := OriginClass(origin)
	return c == OriginClassOperator || c == OriginClassCode
}
