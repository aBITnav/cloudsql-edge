package graphql

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
	"github.com/aBITnav/cloudsql-edge/internal/guardrails"
)

// Request is the standard GraphQL-over-HTTP JSON request payload.
type Request struct {
	Query         string         `json:"query"`
	OperationName string         `json:"operationName,omitempty"`
	Variables     map[string]any `json:"variables,omitempty"`
}

// Error represents a GraphQL spec error object.
type Error struct {
	Message string `json:"message"`
	Code    string `json:"code,omitempty"`
}

// Response is the standard GraphQL-over-HTTP JSON response envelope.
type Response struct {
	Data   map[string]any `json:"data,omitempty"`
	Errors []Error        `json:"errors,omitempty"`
}

// Engine executes declarative GraphQL queries, Relay cursor connections, FK-batched nested joins
// (DataLoader-style), introspection, and mutations strictly over allowlisted REST entities.
type Engine struct {
	cfg      config.GraphQLConfig
	entities map[string]config.RESTEntityConfig
	singular map[string]config.RESTEntityConfig
	redactor *guardrails.Redactor
}

// NewEngine constructs an auto-generated GraphQL Engine from configured RESTEntityConfig allowlists.
func NewEngine(gqlCfg config.GraphQLConfig, restCfg config.RESTConfig, redactor *guardrails.Redactor) *Engine {
	if gqlCfg.MaxDepth <= 0 {
		gqlCfg.MaxDepth = 5
	}
	if gqlCfg.MaxComplexity <= 0 {
		gqlCfg.MaxComplexity = 100
	}
	entities := make(map[string]config.RESTEntityConfig, len(restCfg.Entities))
	singular := make(map[string]config.RESTEntityConfig, len(restCfg.Entities))
	for _, e := range restCfg.Entities {
		if e.PrimaryKey == "" {
			e.PrimaryKey = "id"
		}
		if e.DefaultLimit <= 0 {
			e.DefaultLimit = 50
		}
		if e.MaxLimit <= 0 {
			e.MaxLimit = 500
		}
		entities[e.Name] = e
		singular[toSingular(e.Name)] = e
	}
	return &Engine{
		cfg:      gqlCfg,
		entities: entities,
		singular: singular,
		redactor: redactor,
	}
}

// Execute parses, depth/complexity-validates, and executes a GraphQL document with RLS & conditional PII DDM.
func (e *Engine) Execute(
	ctx context.Context,
	dbEng db.Engine,
	principal auth.Principal,
	sessionVars map[string]string,
	req Request,
) (Response, bool, int) {
	if !e.cfg.Enabled {
		return Response{Errors: []Error{{Message: "GraphQL endpoint is disabled", Code: "GRAPHQL_DISABLED"}}}, false, 0
	}
	doc, err := parseDocument(req.Query, req.Variables)
	if err != nil {
		return Response{Errors: []Error{{Message: err.Error(), Code: "GRAPHQL_SYNTAX_ERROR"}}}, false, 0
	}
	depth, complexity := measureSelection(doc.SelectionSet, 1)
	if depth > e.cfg.MaxDepth {
		return Response{Errors: []Error{{Message: fmt.Sprintf("query depth %d exceeds max_depth %d", depth, e.cfg.MaxDepth), Code: "MAX_DEPTH_EXCEEDED"}}}, false, 0
	}
	if complexity > e.cfg.MaxComplexity {
		return Response{Errors: []Error{{Message: fmt.Sprintf("query complexity %d exceeds max_complexity %d", complexity, e.cfg.MaxComplexity), Code: "MAX_COMPLEXITY_EXCEEDED"}}}, false, 0
	}

	data := make(map[string]any, len(doc.SelectionSet))
	var errs []Error
	didWrite := false
	piiCount := 0
	abacCtx := guardrails.ABACContext{Principal: principal, Channel: "graphql"}

	for _, field := range doc.SelectionSet {
		outKey := field.Alias
		if outKey == "" {
			outKey = field.Name
		}

		if doc.Operation == "mutation" {
			if principal.ReadOnly || !principal.HasScope(auth.ScopeQueryWrite) {
				errs = append(errs, Error{Message: "GraphQL mutations require write permissions", Code: "FORBIDDEN"})
				continue
			}
			val, redacted, mErr := e.execMutation(ctx, dbEng, sessionVars, abacCtx, field)
			piiCount += redacted
			if mErr != nil {
				errs = append(errs, Error{Message: mErr.Error(), Code: "MUTATION_ERROR"})
				continue
			}
			didWrite = true
			data[outKey] = val
			continue
		}

		// Introspection
		if field.Name == "__schema" || field.Name == "__type" {
			if !e.cfg.EnableIntrospection {
				errs = append(errs, Error{Message: "GraphQL introspection is disabled", Code: "INTROSPECTION_DISABLED"})
				continue
			}
			data[outKey] = e.execIntrospection(field)
			continue
		}

		val, redacted, qErr := e.execQueryField(ctx, dbEng, sessionVars, abacCtx, field)
		piiCount += redacted
		if qErr != nil {
			errs = append(errs, Error{Message: qErr.Error(), Code: "QUERY_ERROR"})
			continue
		}
		data[outKey] = val
	}

	return Response{Data: data, Errors: errs}, didWrite, piiCount
}

func (e *Engine) execQueryField(
	ctx context.Context,
	dbEng db.Engine,
	sessionVars map[string]string,
	abacCtx guardrails.ABACContext,
	field gqlField,
) (any, int, error) {
	// Relay Connection query: e.g. usersConnection(first: 10, after: "...")
	if strings.HasSuffix(field.Name, "Connection") {
		entName := strings.TrimSuffix(field.Name, "Connection")
		ent, ok := e.entities[entName]
		if !ok {
			return nil, 0, fmt.Errorf("unknown GraphQL connection %q", field.Name)
		}
		return e.execRelayConnection(ctx, dbEng, sessionVars, abacCtx, ent, field)
	}

	// Single entity lookup by PK: e.g. user(id: 1) { id email }
	if ent, ok := e.singular[field.Name]; ok && field.Name != ent.Name {
		if !methodAllowed(ent, "GET") {
			return nil, 0, fmt.Errorf("GET not allowed on entity %q", ent.Name)
		}
		idVal, hasID := field.Args[ent.PrimaryKey]
		if !hasID {
			idVal, hasID = field.Args["id"]
		}
		if !hasID {
			return nil, 0, fmt.Errorf("%s requires %q argument", field.Name, ent.PrimaryKey)
		}
		cols, nested := splitRequestedColumns(ent, field.SelectionSet)
		sqlStr := fmt.Sprintf("SELECT %s FROM %s WHERE %s = %s LIMIT 1",
			strings.Join(cols, ", "), ent.Table, ent.PrimaryKey, placeholder(dbEng.Dialect(), 1))
		res, err := dbEng.Query(ctx, sqlStr, []any{idVal}, db.QueryOptions{
			MaxRows:     1,
			RowFormat:   db.RowFormatObject,
			Target:      db.TargetPrimary,
			ReadOnlyTx:  true,
			SessionVars: sessionVars,
		})
		if err != nil {
			return nil, 0, err
		}
		pii := e.redact(res, abacCtx)
		if len(res.Rows) == 0 {
			return nil, pii, nil
		}
		if len(nested) > 0 {
			nPII, err := e.resolveNestedRelations(ctx, dbEng, sessionVars, abacCtx, res.Rows, nested)
			pii += nPII
			if err != nil {
				return nil, pii, err
			}
		}
		return projectRow(res.Rows[0], field.SelectionSet), pii, nil
	}

	// Entity collection query: e.g. users(limit: 10, offset: 0, where: { active: true }) { id email }
	ent, ok := e.entities[field.Name]
	if !ok {
		return nil, 0, fmt.Errorf("unknown GraphQL field %q", field.Name)
	}
	if !methodAllowed(ent, "GET") {
		return nil, 0, fmt.Errorf("GET not allowed on entity %q", ent.Name)
	}
	rows, pii, err := e.fetchEntityRows(ctx, dbEng, sessionVars, abacCtx, ent, field)
	if err != nil {
		return nil, pii, err
	}
	projected := make([]map[string]any, 0, len(rows))
	for _, r := range rows {
		projected = append(projected, projectRow(r, field.SelectionSet))
	}
	return projected, pii, nil
}

func (e *Engine) execRelayConnection(
	ctx context.Context,
	dbEng db.Engine,
	sessionVars map[string]string,
	abacCtx guardrails.ABACContext,
	ent config.RESTEntityConfig,
	field gqlField,
) (any, int, error) {
	if !methodAllowed(ent, "GET") {
		return nil, 0, fmt.Errorf("GET not allowed on entity %q", ent.Name)
	}
	first := intArg(field.Args, "first", ent.DefaultLimit)
	if first > ent.MaxLimit {
		first = ent.MaxLimit
	}
	offset := decodeCursor(strArg(field.Args, "after"))

	// Extract node selection set inside edges { node { ... } }
	nodeSel := extractConnectionNodeSelection(field.SelectionSet)
	subField := gqlField{
		Name: ent.Name,
		Args: map[string]any{
			"limit":  first + 1,
			"offset": offset,
			"where":  field.Args["where"],
		},
		SelectionSet: nodeSel,
	}
	rows, pii, err := e.fetchEntityRows(ctx, dbEng, sessionVars, abacCtx, ent, subField)
	if err != nil {
		return nil, pii, err
	}
	hasNext := len(rows) > first
	if hasNext {
		rows = rows[:first]
	}
	edges := make([]map[string]any, 0, len(rows))
	endCursor := ""
	for i, r := range rows {
		cur := encodeCursor(offset + i + 1)
		endCursor = cur
		node := r
		if len(nodeSel) > 0 {
			node = projectRow(r, nodeSel)
		}
		edges = append(edges, map[string]any{
			"cursor": cur,
			"node":   node,
		})
	}
	return map[string]any{
		"edges": edges,
		"pageInfo": map[string]any{
			"hasNextPage": hasNext,
			"endCursor":   endCursor,
		},
	}, pii, nil
}

func (e *Engine) fetchEntityRows(
	ctx context.Context,
	dbEng db.Engine,
	sessionVars map[string]string,
	abacCtx guardrails.ABACContext,
	ent config.RESTEntityConfig,
	field gqlField,
) ([]map[string]any, int, error) {
	cols, nested := splitRequestedColumns(ent, field.SelectionSet)
	// Ensure FK columns needed for batched nested joins are fetched even if omitted from scalar selection.
	for _, nf := range nested {
		fkCol := toSingular(nf.Name) + "_id"
		if !slices.Contains(cols, fkCol) && (len(ent.Columns) == 0 || slices.Contains(ent.Columns, fkCol)) {
			cols = append(cols, fkCol)
		}
	}

	limit := intArg(field.Args, "limit", ent.DefaultLimit)
	if limit <= 0 {
		limit = ent.DefaultLimit
	}
	if limit > ent.MaxLimit {
		limit = ent.MaxLimit
	}
	offset := intArg(field.Args, "offset", 0)
	if after := strArg(field.Args, "after"); after != "" && offset == 0 {
		offset = decodeCursor(after)
	}

	var whereParts []string
	var params []any
	if whereMap, ok := field.Args["where"].(map[string]any); ok {
		for k, v := range whereMap {
			if !isColumnAllowed(ent, k) {
				return nil, 0, fmt.Errorf("filter column %q is not allowlisted on %q", k, ent.Name)
			}
			params = append(params, v)
			whereParts = append(whereParts, fmt.Sprintf("%s = %s", k, placeholder(dbEng.Dialect(), len(params))))
		}
	}

	sqlStr := fmt.Sprintf("SELECT %s FROM %s", strings.Join(cols, ", "), ent.Table)
	if len(whereParts) > 0 {
		sqlStr += " WHERE " + strings.Join(whereParts, " AND ")
	}
	sqlStr += fmt.Sprintf(" LIMIT %d", limit)
	if offset > 0 {
		sqlStr += fmt.Sprintf(" OFFSET %d", offset)
	}

	res, err := dbEng.Query(ctx, sqlStr, params, db.QueryOptions{
		MaxRows:     limit,
		RowFormat:   db.RowFormatObject,
		Target:      db.TargetPrimary,
		ReadOnlyTx:  true,
		SessionVars: sessionVars,
	})
	if err != nil {
		return nil, 0, err
	}
	pii := e.redact(res, abacCtx)

	if len(nested) > 0 && len(res.Rows) > 0 {
		nPII, err := e.resolveNestedRelations(ctx, dbEng, sessionVars, abacCtx, res.Rows, nested)
		pii += nPII
		if err != nil {
			return nil, pii, err
		}
	}
	return res.Rows, pii, nil
}

// resolveNestedRelations performs DataLoader-style batched FK resolution (1 query per nested relation, zero N+1).
func (e *Engine) resolveNestedRelations(
	ctx context.Context,
	dbEng db.Engine,
	sessionVars map[string]string,
	abacCtx guardrails.ABACContext,
	parentRows []map[string]any,
	nested []gqlField,
) (int, error) {
	totalPII := 0
	for _, nf := range nested {
		targetEnt, ok := e.singular[nf.Name]
		if !ok {
			targetEnt, ok = e.entities[nf.Name]
		}
		if !ok || !methodAllowed(targetEnt, "GET") {
			continue
		}
		fkCol := toSingular(nf.Name) + "_id"
		seen := make(map[string]any)
		var keys []any
		for _, r := range parentRows {
			if v, exists := r[fkCol]; exists && v != nil {
				sk := fmt.Sprint(v)
				if _, dup := seen[sk]; !dup {
					seen[sk] = v
					keys = append(keys, v)
				}
			}
		}
		if len(keys) == 0 {
			continue
		}
		cols, _ := splitRequestedColumns(targetEnt, nf.SelectionSet)
		if !slices.Contains(cols, targetEnt.PrimaryKey) {
			cols = append([]string{targetEnt.PrimaryKey}, cols...)
		}
		// Single batched query across all parent FK IDs (zero N+1).
		phs := make([]string, len(keys))
		for i := range keys {
			phs[i] = placeholder(dbEng.Dialect(), i+1)
		}
		sqlStr := fmt.Sprintf("SELECT %s FROM %s WHERE %s IN (%s)",
			strings.Join(cols, ", "), targetEnt.Table, targetEnt.PrimaryKey, strings.Join(phs, ", "))
		res, err := dbEng.Query(ctx, sqlStr, keys, db.QueryOptions{
			MaxRows:     len(keys) + 50,
			RowFormat:   db.RowFormatObject,
			Target:      db.TargetPrimary,
			ReadOnlyTx:  true,
			SessionVars: sessionVars,
		})
		if err != nil {
			return totalPII, err
		}
		totalPII += e.redact(res, abacCtx)
		byPK := make(map[string]map[string]any, len(res.Rows))
		for _, cr := range res.Rows {
			byPK[fmt.Sprint(cr[targetEnt.PrimaryKey])] = projectRow(cr, nf.SelectionSet)
		}
		outKey := nf.Alias
		if outKey == "" {
			outKey = nf.Name
		}
		for _, pr := range parentRows {
			pr[outKey] = byPK[fmt.Sprint(pr[fkCol])]
		}
	}
	return totalPII, nil
}

func (e *Engine) execMutation(
	ctx context.Context,
	dbEng db.Engine,
	sessionVars map[string]string,
	abacCtx guardrails.ABACContext,
	field gqlField,
) (any, int, error) {
	switch {
	case strings.HasPrefix(field.Name, "create"):
		ent, ok := e.findEntityByMutationSuffix(strings.TrimPrefix(field.Name, "create"))
		if !ok || !methodAllowed(ent, "POST") {
			return nil, 0, fmt.Errorf("create mutation not allowed for %q", field.Name)
		}
		input, _ := field.Args["input"].(map[string]any)
		if len(input) == 0 {
			return nil, 0, errors.New("create mutation requires 'input' object")
		}
		var cols, phs []string
		var params []any
		for k, v := range input {
			if !slices.Contains(ent.WritableFields, k) {
				return nil, 0, fmt.Errorf("field %q is not writable on %q", k, ent.Name)
			}
			cols = append(cols, k)
			params = append(params, v)
			phs = append(phs, placeholder(dbEng.Dialect(), len(params)))
		}
		sqlStr := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s) RETURNING *",
			ent.Table, strings.Join(cols, ", "), strings.Join(phs, ", "))
		res, err := dbEng.Query(ctx, sqlStr, params, db.QueryOptions{
			MaxRows: 1, RowFormat: db.RowFormatObject, Target: db.TargetPrimary, SessionVars: sessionVars,
		})
		if err != nil {
			return nil, 0, err
		}
		pii := e.redact(res, abacCtx)
		if len(res.Rows) > 0 {
			return projectRow(res.Rows[0], field.SelectionSet), pii, nil
		}
		return map[string]any{"rows_affected": res.RowsAffected}, pii, nil

	case strings.HasPrefix(field.Name, "update"):
		ent, ok := e.findEntityByMutationSuffix(strings.TrimPrefix(field.Name, "update"))
		if !ok || !methodAllowed(ent, "PATCH") {
			return nil, 0, fmt.Errorf("update mutation not allowed for %q", field.Name)
		}
		idVal, ok := field.Args[ent.PrimaryKey]
		if !ok {
			idVal, ok = field.Args["id"]
		}
		if !ok {
			return nil, 0, fmt.Errorf("update mutation requires %q", ent.PrimaryKey)
		}
		input, _ := field.Args["input"].(map[string]any)
		if len(input) == 0 {
			return nil, 0, errors.New("update mutation requires 'input' object")
		}
		var sets []string
		var params []any
		for k, v := range input {
			if !slices.Contains(ent.WritableFields, k) {
				return nil, 0, fmt.Errorf("field %q is not writable on %q", k, ent.Name)
			}
			params = append(params, v)
			sets = append(sets, fmt.Sprintf("%s = %s", k, placeholder(dbEng.Dialect(), len(params))))
		}
		params = append(params, idVal)
		sqlStr := fmt.Sprintf("UPDATE %s SET %s WHERE %s = %s RETURNING *",
			ent.Table, strings.Join(sets, ", "), ent.PrimaryKey, placeholder(dbEng.Dialect(), len(params)))
		res, err := dbEng.Query(ctx, sqlStr, params, db.QueryOptions{
			MaxRows: 1, RowFormat: db.RowFormatObject, Target: db.TargetPrimary, SessionVars: sessionVars,
		})
		if err != nil {
			return nil, 0, err
		}
		pii := e.redact(res, abacCtx)
		if len(res.Rows) > 0 {
			return projectRow(res.Rows[0], field.SelectionSet), pii, nil
		}
		return map[string]any{"rows_affected": res.RowsAffected}, pii, nil

	case strings.HasPrefix(field.Name, "delete"):
		ent, ok := e.findEntityByMutationSuffix(strings.TrimPrefix(field.Name, "delete"))
		if !ok || !methodAllowed(ent, "DELETE") {
			return nil, 0, fmt.Errorf("delete mutation not allowed for %q", field.Name)
		}
		idVal, ok := field.Args[ent.PrimaryKey]
		if !ok {
			idVal, ok = field.Args["id"]
		}
		if !ok {
			return nil, 0, fmt.Errorf("delete mutation requires %q", ent.PrimaryKey)
		}
		sqlStr := fmt.Sprintf("DELETE FROM %s WHERE %s = %s", ent.Table, ent.PrimaryKey, placeholder(dbEng.Dialect(), 1))
		res, err := dbEng.Query(ctx, sqlStr, []any{idVal}, db.QueryOptions{
			MaxRows: 1, RowFormat: db.RowFormatObject, Target: db.TargetPrimary, SessionVars: sessionVars,
		})
		if err != nil {
			return nil, 0, err
		}
		return map[string]any{"deleted": true, "rows_affected": res.RowsAffected}, 0, nil

	default:
		return nil, 0, fmt.Errorf("unknown GraphQL mutation %q", field.Name)
	}
}

func (e *Engine) execIntrospection(field gqlField) map[string]any {
	var types []map[string]any
	for _, ent := range e.entities {
		var fields []map[string]any
		for _, c := range ent.Columns {
			fields = append(fields, map[string]any{"name": c})
		}
		types = append(types, map[string]any{
			"name":   ent.Name,
			"kind":   "OBJECT",
			"fields": fields,
		})
	}
	if field.Name == "__type" {
		want := strArg(field.Args, "name")
		for _, tp := range types {
			if tp["name"] == want {
				return tp
			}
		}
		return nil
	}
	return map[string]any{
		"queryType":    map[string]any{"name": "Query"},
		"mutationType": map[string]any{"name": "Mutation"},
		"types":        types,
	}
}

func (e *Engine) redact(res *db.QueryResult, abacCtx guardrails.ABACContext) int {
	if e.redactor == nil {
		return 0
	}
	return e.redactor.RedactResultWithContext(res, false, abacCtx)
}

func (e *Engine) findEntityByMutationSuffix(suffix string) (config.RESTEntityConfig, bool) {
	low := strings.ToLower(suffix)
	if ent, ok := e.singular[low]; ok {
		return ent, true
	}
	if ent, ok := e.entities[low]; ok {
		return ent, true
	}
	return config.RESTEntityConfig{}, false
}

func splitRequestedColumns(ent config.RESTEntityConfig, sel []gqlField) ([]string, []gqlField) {
	if len(sel) == 0 {
		if len(ent.Columns) > 0 {
			return append([]string(nil), ent.Columns...), nil
		}
		return []string{"*"}, nil
	}
	var cols []string
	var nested []gqlField
	for _, f := range sel {
		if len(f.SelectionSet) > 0 {
			nested = append(nested, f)
			continue
		}
		if isColumnAllowed(ent, f.Name) {
			cols = append(cols, f.Name)
		}
	}
	if len(cols) == 0 {
		if len(ent.Columns) > 0 {
			cols = append([]string(nil), ent.Columns...)
		} else {
			cols = []string{"*"}
		}
	}
	return cols, nested
}

func isColumnAllowed(ent config.RESTEntityConfig, col string) bool {
	if len(ent.Columns) == 0 {
		return isIdent(col)
	}
	return slices.Contains(ent.Columns, col)
}

func methodAllowed(ent config.RESTEntityConfig, method string) bool {
	if len(ent.AllowMethods) == 0 {
		return method == "GET"
	}
	for _, m := range ent.AllowMethods {
		if strings.EqualFold(m, method) {
			return true
		}
	}
	return false
}

func projectRow(row map[string]any, sel []gqlField) map[string]any {
	if len(sel) == 0 {
		return row
	}
	out := make(map[string]any, len(sel))
	for _, f := range sel {
		key := f.Alias
		if key == "" {
			key = f.Name
		}
		if v, ok := row[key]; ok {
			out[key] = v
		} else if v, ok := row[f.Name]; ok {
			out[key] = v
		}
	}
	return out
}

func extractConnectionNodeSelection(sel []gqlField) []gqlField {
	for _, f := range sel {
		if f.Name == "edges" {
			for _, ef := range f.SelectionSet {
				if ef.Name == "node" {
					return ef.SelectionSet
				}
			}
		}
	}
	return nil
}

func toSingular(name string) string {
	low := strings.ToLower(strings.TrimSpace(name))
	if strings.HasSuffix(low, "ies") && len(low) > 3 {
		return low[:len(low)-3] + "y"
	}
	if strings.HasSuffix(low, "s") && len(low) > 1 {
		return low[:len(low)-1]
	}
	return low
}

func placeholder(dialect config.EngineKind, idx int) string {
	switch dialect {
	case config.EngineMySQL:
		return "?"
	case config.EngineSQLServer:
		return fmt.Sprintf("@p%d", idx)
	default:
		return fmt.Sprintf("$%d", idx)
	}
}

func encodeCursor(offset int) string {
	return base64.StdEncoding.EncodeToString([]byte("cursor:" + strconv.Itoa(offset)))
}

func decodeCursor(cur string) int {
	if cur == "" {
		return 0
	}
	b, err := base64.StdEncoding.DecodeString(cur)
	if err != nil {
		return 0
	}
	s := strings.TrimPrefix(string(b), "cursor:")
	n, _ := strconv.Atoi(s)
	if n < 0 {
		return 0
	}
	return n
}

func intArg(args map[string]any, key string, def int) int {
	v, ok := args[key]
	if !ok {
		return def
	}
	switch n := v.(type) {
	case int:
		return n
	case int64:
		return int(n)
	case float64:
		return int(n)
	}
	return def
}

func strArg(args map[string]any, key string) string {
	s, _ := args[key].(string)
	return s
}

func isIdent(s string) bool {
	if s == "" {
		return false
	}
	for i, r := range s {
		if i == 0 && !unicode.IsLetter(r) && r != '_' {
			return false
		}
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) && r != '_' {
			return false
		}
	}
	return true
}

// --- Zero-dependency Recursive-Descent GraphQL Parser ---

type gqlDocument struct {
	Operation    string // "query" | "mutation"
	SelectionSet []gqlField
}

type gqlField struct {
	Alias        string
	Name         string
	Args         map[string]any
	SelectionSet []gqlField
}

func measureSelection(fields []gqlField, depth int) (maxDepth int, complexity int) {
	maxDepth = depth
	for _, f := range fields {
		complexity++
		if len(f.SelectionSet) > 0 {
			d, c := measureSelection(f.SelectionSet, depth+1)
			if d > maxDepth {
				maxDepth = d
			}
			complexity += c
		}
	}
	return maxDepth, complexity
}

type parser struct {
	src  string
	pos  int
	vars map[string]any
}

func parseDocument(src string, vars map[string]any) (gqlDocument, error) {
	p := &parser{src: src, vars: vars}
	p.skipWS()
	doc := gqlDocument{Operation: "query"}
	if p.peek() == '{' {
		sel, err := p.parseSelectionSet()
		if err != nil {
			return gqlDocument{}, err
		}
		doc.SelectionSet = sel
		return doc, nil
	}
	op := p.parseIdent()
	if op != "query" && op != "mutation" {
		return gqlDocument{}, fmt.Errorf("expected 'query', 'mutation', or '{', got %q", op)
	}
	doc.Operation = op
	p.skipWS()
	// Optional operation name
	if p.peek() != '(' && p.peek() != '{' {
		_ = p.parseIdent()
		p.skipWS()
	}
	// Optional variable definitions: ($id: Int!)
	if p.peek() == '(' {
		p.skipBalanced('(', ')')
		p.skipWS()
	}
	sel, err := p.parseSelectionSet()
	if err != nil {
		return gqlDocument{}, err
	}
	doc.SelectionSet = sel
	return doc, nil
}

func (p *parser) parseSelectionSet() ([]gqlField, error) {
	if !p.consume('{') {
		return nil, errors.New("expected '{' to start selection set")
	}
	var fields []gqlField
	for {
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, errors.New("unexpected EOF inside selection set")
		}
		if p.peek() == '}' {
			p.pos++
			return fields, nil
		}
		name := p.parseIdent()
		if name == "" {
			return nil, fmt.Errorf("expected field name at offset %d", p.pos)
		}
		f := gqlField{Name: name}
		p.skipWS()
		if p.peek() == ':' {
			p.pos++
			p.skipWS()
			f.Alias = name
			f.Name = p.parseIdent()
			p.skipWS()
		}
		if p.peek() == '(' {
			args, err := p.parseArgs()
			if err != nil {
				return nil, err
			}
			f.Args = args
			p.skipWS()
		}
		if p.peek() == '{' {
			sub, err := p.parseSelectionSet()
			if err != nil {
				return nil, err
			}
			f.SelectionSet = sub
		}
		fields = append(fields, f)
	}
}

func (p *parser) parseArgs() (map[string]any, error) {
	p.consume('(')
	out := make(map[string]any)
	for {
		p.skipWS()
		if p.pos >= len(p.src) {
			return nil, errors.New("unexpected EOF inside arguments")
		}
		if p.peek() == ')' {
			p.pos++
			return out, nil
		}
		k := p.parseIdent()
		p.skipWS()
		if !p.consume(':') {
			return nil, fmt.Errorf("expected ':' after argument %q", k)
		}
		p.skipWS()
		v, err := p.parseValue()
		if err != nil {
			return nil, err
		}
		out[k] = v
	}
}

func (p *parser) parseValue() (any, error) {
	p.skipWS()
	if p.pos >= len(p.src) {
		return nil, errors.New("unexpected EOF parsing value")
	}
	ch := p.peek()
	switch {
	case ch == '$':
		p.pos++
		varName := p.parseIdent()
		if p.vars == nil {
			return nil, nil
		}
		return p.vars[varName], nil
	case ch == '"':
		return p.parseString()
	case ch == '{':
		p.pos++
		obj := make(map[string]any)
		for {
			p.skipWS()
			if p.peek() == '}' {
				p.pos++
				return obj, nil
			}
			k := p.parseIdent()
			p.skipWS()
			if !p.consume(':') {
				return nil, fmt.Errorf("expected ':' after object field %q", k)
			}
			v, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			obj[k] = v
		}
	case ch == '[':
		p.pos++
		var arr []any
		for {
			p.skipWS()
			if p.peek() == ']' {
				p.pos++
				return arr, nil
			}
			v, err := p.parseValue()
			if err != nil {
				return nil, err
			}
			arr = append(arr, v)
		}
	case ch == '-' || (ch >= '0' && ch <= '9'):
		start := p.pos
		if ch == '-' {
			p.pos++
		}
		isFloat := false
		for p.pos < len(p.src) && ((p.src[p.pos] >= '0' && p.src[p.pos] <= '9') || p.src[p.pos] == '.') {
			if p.src[p.pos] == '.' {
				isFloat = true
			}
			p.pos++
		}
		numStr := p.src[start:p.pos]
		if isFloat {
			return strconv.ParseFloat(numStr, 64)
		}
		return strconv.Atoi(numStr)
	default:
		ident := p.parseIdent()
		switch ident {
		case "true":
			return true, nil
		case "false":
			return false, nil
		case "null":
			return nil, nil
		default:
			return ident, nil
		}
	}
}

func (p *parser) parseString() (string, error) {
	p.pos++ // skip opening "
	var b strings.Builder
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		p.pos++
		if c == '"' {
			return b.String(), nil
		}
		if c == '\\' && p.pos < len(p.src) {
			next := p.src[p.pos]
			p.pos++
			b.WriteByte(next)
			continue
		}
		b.WriteByte(c)
	}
	return "", errors.New("unterminated string literal")
}

func (p *parser) parseIdent() string {
	start := p.pos
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' {
			p.pos++
		} else {
			break
		}
	}
	return p.src[start:p.pos]
}

func (p *parser) skipWS() {
	for p.pos < len(p.src) {
		c := p.src[p.pos]
		if c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',' {
			p.pos++
		} else if c == '#' {
			for p.pos < len(p.src) && p.src[p.pos] != '\n' {
				p.pos++
			}
		} else {
			break
		}
	}
}

func (p *parser) skipBalanced(open, closeCh byte) {
	depth := 0
	for p.pos < len(p.src) {
		if p.src[p.pos] == open {
			depth++
		} else if p.src[p.pos] == closeCh {
			depth--
			if depth == 0 {
				p.pos++
				return
			}
		}
		p.pos++
	}
}

func (p *parser) peek() byte {
	if p.pos >= len(p.src) {
		return 0
	}
	return p.src[p.pos]
}

func (p *parser) consume(ch byte) bool {
	if p.peek() == ch {
		p.pos++
		return true
	}
	return false
}
