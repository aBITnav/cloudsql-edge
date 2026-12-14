package guardrails

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
)

// ABACContext supplies runtime request attributes to declarative Policy-as-Code rules.
type ABACContext struct {
	Principal auth.Principal
	Kind      StatementKind
	Database  string
	Channel   string // "http", "mcp", "rest", "batch", "tx"
	Now       time.Time
}

// ABACDecision is the outcome of evaluating configured Policy-as-Code rules.
type ABACDecision struct {
	Allowed         bool
	RequireApproval bool
	RuleName        string
	Message         string
}

// EvaluateABAC checks declarative ABAC & change-window rules in order.
// Supported expression syntax:
//   - Boolean combinators: `&&`, `||`, parentheses `(...)`
//   - Comparisons: `==`, `!=`, `<`, `<=`, `>`, `>=`
//   - Variables: `kind`, `sub`, `tenant`, `database`, `channel`, `hour_utc`, `weekday_utc`, `read_only`, `attr.<name>`
func EvaluateABAC(rules []config.ABACRule, ctx ABACContext) ABACDecision {
	if len(rules) == 0 {
		return ABACDecision{Allowed: true}
	}
	if ctx.Now.IsZero() {
		ctx.Now = time.Now().UTC()
	}
	for _, rule := range rules {
		if strings.TrimSpace(rule.Expression) == "" {
			continue
		}
		matched := evalExpr(rule.Expression, ctx)
		if !matched {
			continue
		}
		msg := rule.Message
		if msg == "" {
			msg = fmt.Sprintf("request matched policy rule %q", rule.Name)
		}
		switch strings.ToLower(strings.TrimSpace(rule.Effect)) {
		case "require_approval":
			return ABACDecision{Allowed: false, RequireApproval: true, RuleName: rule.Name, Message: msg}
		default: // "deny"
			return ABACDecision{Allowed: false, RuleName: rule.Name, Message: msg}
		}
	}
	return ABACDecision{Allowed: true}
}

func evalExpr(expr string, ctx ABACContext) bool {
	expr = strings.TrimSpace(expr)
	for strings.HasPrefix(expr, "(") && strings.HasSuffix(expr, ")") && matchingOuterParens(expr) {
		expr = strings.TrimSpace(expr[1 : len(expr)-1])
	}

	// Lowest precedence: top-level ||
	if parts := splitTopLevel(expr, "||"); len(parts) > 1 {
		for _, p := range parts {
			if evalExpr(p, ctx) {
				return true
			}
		}
		return false
	}

	// Next precedence: top-level &&
	if parts := splitTopLevel(expr, "&&"); len(parts) > 1 {
		for _, p := range parts {
			if !evalExpr(p, ctx) {
				return false
			}
		}
		return true
	}

	// Atomic comparison
	for _, op := range []string{"==", "!=", "<=", ">=", "<", ">"} {
		if idx := findTopLevelOp(expr, op); idx > 0 {
			lhs := strings.TrimSpace(expr[:idx])
			rhs := strings.TrimSpace(expr[idx+len(op):])
			return compareValues(resolveOperand(lhs, ctx), op, resolveOperand(rhs, ctx))
		}
	}
	return false
}

func resolveOperand(tok string, ctx ABACContext) any {
	tok = strings.TrimSpace(tok)
	if len(tok) >= 2 && ((tok[0] == '"' && tok[len(tok)-1] == '"') || (tok[0] == '\'' && tok[len(tok)-1] == '\'')) {
		return tok[1 : len(tok)-1]
	}
	if tok == "true" {
		return true
	}
	if tok == "false" {
		return false
	}
	if n, err := strconv.ParseInt(tok, 10, 64); err == nil {
		return n
	}
	switch tok {
	case "kind":
		return string(ctx.Kind)
	case "sub":
		return ctx.Principal.Subject
	case "tenant":
		t, _ := ctx.Principal.ClaimValue("tenant_id")
		return t
	case "database":
		if ctx.Database == "" {
			return "default"
		}
		return ctx.Database
	case "channel":
		return ctx.Channel
	case "read_only":
		return ctx.Principal.ReadOnly
	case "hour_utc":
		return int64(ctx.Now.UTC().Hour())
	case "weekday_utc":
		return int64(ctx.Now.UTC().Weekday())
	default:
		if strings.HasPrefix(tok, "attr.") {
			v, _ := ctx.Principal.ClaimValue(strings.TrimPrefix(tok, "attr."))
			return v
		}
		return tok
	}
}

func compareValues(lhs any, op string, rhs any) bool {
	if li, okL := lhs.(int64); okL {
		if ri, okR := rhs.(int64); okR {
			switch op {
			case "==":
				return li == ri
			case "!=":
				return li != ri
			case "<":
				return li < ri
			case "<=":
				return li <= ri
			case ">":
				return li > ri
			case ">=":
				return li >= ri
			}
		}
	}
	ls := fmt.Sprint(lhs)
	rs := fmt.Sprint(rhs)
	switch op {
	case "==":
		return ls == rs
	case "!=":
		return ls != rs
	case "<":
		return ls < rs
	case "<=":
		return ls <= rs
	case ">":
		return ls > rs
	case ">=":
		return ls >= rs
	default:
		return false
	}
}

func matchingOuterParens(s string) bool {
	depth := 0
	for i := 0; i < len(s); i++ {
		if s[i] == '(' {
			depth++
		} else if s[i] == ')' {
			depth--
			if depth == 0 && i < len(s)-1 {
				return false
			}
		}
	}
	return depth == 0
}

func splitTopLevel(s, sep string) []string {
	var out []string
	depth := 0
	inQuote := byte(0)
	start := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
		} else if depth == 0 && strings.HasPrefix(s[i:], sep) {
			out = append(out, s[start:i])
			i += len(sep) - 1
			start = i + 1
		}
	}
	out = append(out, s[start:])
	return out
}

func findTopLevelOp(s, op string) int {
	depth := 0
	inQuote := byte(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if inQuote != 0 {
			if c == inQuote {
				inQuote = 0
			}
			continue
		}
		if c == '"' || c == '\'' {
			inQuote = c
			continue
		}
		if c == '(' {
			depth++
		} else if c == ')' {
			depth--
		} else if depth == 0 && strings.HasPrefix(s[i:], op) {
			// Avoid matching single '<' or '>' inside '<=' or '>='
			if (op == "<" || op == ">") && i+1 < len(s) && s[i+1] == '=' {
				continue
			}
			return i
		}
	}
	return -1
}
