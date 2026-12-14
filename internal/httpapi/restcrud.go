package httpapi

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/aBITnav/cloudsql-edge/internal/auth"
	"github.com/aBITnav/cloudsql-edge/internal/config"
	"github.com/aBITnav/cloudsql-edge/internal/db"
)

// handleRESTCollection serves GET (list/filter/paginate) and POST (insert) on /v1/rest/{entity}.
func (s *Server) handleRESTCollection(w http.ResponseWriter, r *http.Request) {
	entityName := r.PathValue("entity")
	entity, ok := s.restEntities[entityName]
	if !ok {
		s.writeError(w, r, http.StatusNotFound, "REST_ENTITY_NOT_FOUND", fmt.Sprintf("REST entity %q is not exposed", entityName), "Configure rest.entities in cloudsql-edge.yaml.", false, "")
		return
	}
	if !restMethodAllowed(entity, r.Method) {
		s.writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", fmt.Sprintf("method %s is not allowed on %q", r.Method, entityName), "", false, "")
		return
	}

	principal, _ := auth.PrincipalFromContext(r.Context())
	engine, dbName, err := s.resolveEngine(r, "")
	if err != nil {
		s.writeEngineResolveError(w, r, err)
		return
	}
	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "Authenticate with required RLS claims.", false, "")
		return
	}

	isMySQL := engine.Dialect() == config.EngineMySQL
	ph := func(n int) string {
		if isMySQL {
			return "?"
		}
		return fmt.Sprintf("$%d", n)
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, 0))
	defer cancel()

	switch r.Method {
	case http.MethodGet:
		cols := "*"
		if len(entity.Columns) > 0 {
			cols = strings.Join(entity.Columns, ", ")
		}
		var where []string
		var args []any
		// Support equality filters via ?filter.<col>=<val> strictly on allowlisted columns!
		var filterKeys []string
		for k := range r.URL.Query() {
			if strings.HasPrefix(k, "filter.") {
				filterKeys = append(filterKeys, k)
			}
		}
		sort.Strings(filterKeys)
		for _, k := range filterKeys {
			col := strings.TrimPrefix(k, "filter.")
			if len(entity.Columns) > 0 && !slices.Contains(entity.Columns, col) {
				s.writeError(w, r, http.StatusBadRequest, "INVALID_FILTER_COLUMN", fmt.Sprintf("column %q is not allowlisted for entity %q", col, entity.Name), "", false, "")
				return
			}
			args = append(args, parseQueryScalar(r.URL.Query().Get(k)))
			where = append(where, fmt.Sprintf("%s = %s", col, ph(len(args))))
		}

		limit := entity.DefaultLimit
		if limit <= 0 {
			limit = 50
		}
		if rawLim, err := strconv.Atoi(r.URL.Query().Get("limit")); err == nil && rawLim > 0 {
			limit = rawLim
		}
		if entity.MaxLimit > 0 && limit > entity.MaxLimit {
			limit = entity.MaxLimit
		}

		sqlText := fmt.Sprintf("SELECT %s FROM %s", cols, entity.Table)
		if len(where) > 0 {
			sqlText += " WHERE " + strings.Join(where, " AND ")
		}
		if orderBy := strings.TrimSpace(r.URL.Query().Get("order_by")); orderBy != "" && (len(entity.Columns) == 0 || slices.Contains(entity.Columns, orderBy)) {
			dir := "ASC"
			if strings.EqualFold(r.URL.Query().Get("order_dir"), "desc") {
				dir = "DESC"
			}
			sqlText += fmt.Sprintf(" ORDER BY %s %s", orderBy, dir)
		}
		sqlText += fmt.Sprintf(" LIMIT %d", limit)

		target := db.TargetPrimary
		if ok, _ := s.router.ShouldRouteReplica(ctx, dbName, engine, principal.Subject, r.Header.Get("X-CloudSQL-Bookmark")); ok {
			target = db.TargetReplica
		}

		res, err := engine.Query(ctx, sqlText, args, db.QueryOptions{
			MaxRows:     limit,
			RowFormat:   db.RowFormatObject,
			Target:      target,
			ReadOnlyTx:  true,
			SessionVars: sessionVars,
		})
		if err != nil {
			s.writeDBError(w, r, err)
			return
		}
		redacted := s.redactor.RedactResult(res, false)
		s.recordAudit(r, principal, "rest", "GET:"+entity.Name, sqlText, string(res.Target), "ok", "", res.DurationMS, res.RowCount, 0, redacted, false, "")
		writeJSON(w, http.StatusOK, map[string]any{
			"entity": entity.Name,
			"data":   res.Rows,
			"count":  res.RowCount,
			"target": res.Target,
		})

	case http.MethodPost:
		if s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly || !principal.HasScope(auth.ScopeQueryWrite) {
			s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "POST /v1/rest requires 'query:write' scope", "", false, "")
			return
		}
		var payload map[string]any
		if err := s.decodeJSON(w, r, &payload); err != nil || len(payload) == 0 {
			s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "provide a non-empty JSON object of writable fields", "", false, "")
			return
		}
		cols := make([]string, 0, len(payload))
		for k := range payload {
			if len(entity.WritableFields) > 0 && !slices.Contains(entity.WritableFields, k) {
				s.writeError(w, r, http.StatusBadRequest, "FIELD_NOT_WRITABLE", fmt.Sprintf("field %q is not in writable_fields for %q", k, entity.Name), "", false, "")
				return
			}
			cols = append(cols, k)
		}
		sort.Strings(cols)
		phs := make([]string, len(cols))
		args := make([]any, len(cols))
		for i, c := range cols {
			phs[i] = ph(i + 1)
			args[i] = payload[c]
		}
		sqlText := fmt.Sprintf("INSERT INTO %s (%s) VALUES (%s)", entity.Table, strings.Join(cols, ", "), strings.Join(phs, ", "))
		if !isMySQL {
			sqlText += " RETURNING *"
		}
		res, err := engine.Query(ctx, sqlText, args, db.QueryOptions{
			MaxRows:     1,
			RowFormat:   db.RowFormatObject,
			Target:      db.TargetPrimary,
			SessionVars: sessionVars,
		})
		if err != nil {
			s.writeDBError(w, r, err)
			return
		}
		bm := s.router.RecordWrite(dbName, principal.Subject)
		w.Header().Set("X-CloudSQL-Bookmark", bm)
		s.recordAudit(r, principal, "rest", "POST:"+entity.Name, sqlText, "primary", "ok", "", res.DurationMS, res.RowCount, res.RowsAffected, 0, false, "")
		writeJSON(w, http.StatusCreated, map[string]any{
			"entity":        entity.Name,
			"rows_affected": res.RowsAffected,
			"data":          res.Rows,
			"bookmark":      bm,
		})
	}
}

// handleRESTItem serves GET, PATCH, and DELETE on /v1/rest/{entity}/{id}.
func (s *Server) handleRESTItem(w http.ResponseWriter, r *http.Request) {
	entityName := r.PathValue("entity")
	idRaw := r.PathValue("id")
	entity, ok := s.restEntities[entityName]
	if !ok {
		s.writeError(w, r, http.StatusNotFound, "REST_ENTITY_NOT_FOUND", fmt.Sprintf("REST entity %q is not exposed", entityName), "", false, "")
		return
	}
	if !restMethodAllowed(entity, r.Method) {
		s.writeError(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", fmt.Sprintf("method %s is not allowed on %q", r.Method, entityName), "", false, "")
		return
	}

	principal, _ := auth.PrincipalFromContext(r.Context())
	engine, dbName, err := s.resolveEngine(r, "")
	if err != nil {
		s.writeEngineResolveError(w, r, err)
		return
	}
	sessionVars, rlsErr := principal.ResolveRLSSessionVars(s.cfg.Database.RLS)
	if rlsErr != nil {
		s.writeError(w, r, http.StatusForbidden, "RLS_CLAIM_MISSING", rlsErr.Error(), "", false, "")
		return
	}

	pk := entity.PrimaryKey
	if pk == "" {
		pk = "id"
	}
	idVal := parseQueryScalar(idRaw)
	isMySQL := engine.Dialect() == config.EngineMySQL
	ph := func(n int) string {
		if isMySQL {
			return "?"
		}
		return fmt.Sprintf("$%d", n)
	}

	ctx, cancel := context.WithTimeout(r.Context(), s.effectiveTimeout(principal, 0))
	defer cancel()

	switch r.Method {
	case http.MethodGet:
		cols := "*"
		if len(entity.Columns) > 0 {
			cols = strings.Join(entity.Columns, ", ")
		}
		sqlText := fmt.Sprintf("SELECT %s FROM %s WHERE %s = %s", cols, entity.Table, pk, ph(1))
		res, err := engine.Query(ctx, sqlText, []any{idVal}, db.QueryOptions{
			MaxRows:     1,
			RowFormat:   db.RowFormatObject,
			Target:      db.TargetPrimary,
			ReadOnlyTx:  true,
			SessionVars: sessionVars,
		})
		if err != nil {
			s.writeDBError(w, r, err)
			return
		}
		if len(res.Rows) == 0 {
			s.writeError(w, r, http.StatusNotFound, "ITEM_NOT_FOUND", fmt.Sprintf("%s %q not found", entity.Name, idRaw), "", false, "")
			return
		}
		s.redactor.RedactResult(res, false)
		writeJSON(w, http.StatusOK, map[string]any{"entity": entity.Name, "data": res.Rows[0]})

	case http.MethodPatch:
		if s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly || !principal.HasScope(auth.ScopeQueryWrite) {
			s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "PATCH /v1/rest requires 'query:write' scope", "", false, "")
			return
		}
		var payload map[string]any
		if err := s.decodeJSON(w, r, &payload); err != nil || len(payload) == 0 {
			s.writeError(w, r, http.StatusBadRequest, "INVALID_JSON", "provide fields to update", "", false, "")
			return
		}
		cols := make([]string, 0, len(payload))
		for k := range payload {
			if len(entity.WritableFields) > 0 && !slices.Contains(entity.WritableFields, k) {
				s.writeError(w, r, http.StatusBadRequest, "FIELD_NOT_WRITABLE", fmt.Sprintf("field %q is not writable", k), "", false, "")
				return
			}
			cols = append(cols, k)
		}
		sort.Strings(cols)
		sets := make([]string, len(cols))
		args := make([]any, 0, len(cols)+1)
		for i, c := range cols {
			sets[i] = fmt.Sprintf("%s = %s", c, ph(i+1))
			args = append(args, payload[c])
		}
		args = append(args, idVal)
		sqlText := fmt.Sprintf("UPDATE %s SET %s WHERE %s = %s", entity.Table, strings.Join(sets, ", "), pk, ph(len(args)))
		if !isMySQL {
			sqlText += " RETURNING *"
		}
		res, err := engine.Query(ctx, sqlText, args, db.QueryOptions{MaxRows: 1, RowFormat: db.RowFormatObject, Target: db.TargetPrimary, SessionVars: sessionVars})
		if err != nil {
			s.writeDBError(w, r, err)
			return
		}
		bm := s.router.RecordWrite(dbName, principal.Subject)
		w.Header().Set("X-CloudSQL-Bookmark", bm)
		writeJSON(w, http.StatusOK, map[string]any{"entity": entity.Name, "rows_affected": res.RowsAffected, "data": res.Rows, "bookmark": bm})

	case http.MethodDelete:
		if s.cfg.Guardrails.ReadOnlyGlobal || principal.ReadOnly || !principal.HasScope(auth.ScopeQueryWrite) {
			s.writeError(w, r, http.StatusForbidden, "INSUFFICIENT_SCOPE", "DELETE /v1/rest requires 'query:write' scope", "", false, "")
			return
		}
		sqlText := fmt.Sprintf("DELETE FROM %s WHERE %s = %s", entity.Table, pk, ph(1))
		res, err := engine.Query(ctx, sqlText, []any{idVal}, db.QueryOptions{MaxRows: 1, RowFormat: db.RowFormatObject, Target: db.TargetPrimary, SessionVars: sessionVars})
		if err != nil {
			s.writeDBError(w, r, err)
			return
		}
		bm := s.router.RecordWrite(dbName, principal.Subject)
		w.Header().Set("X-CloudSQL-Bookmark", bm)
		writeJSON(w, http.StatusOK, map[string]any{"entity": entity.Name, "rows_affected": res.RowsAffected, "bookmark": bm})
	}
}

func restMethodAllowed(e config.RESTEntityConfig, method string) bool {
	if len(e.AllowMethods) == 0 {
		return method == http.MethodGet
	}
	for _, m := range e.AllowMethods {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}

func parseQueryScalar(raw string) any {
	if raw == "true" {
		return true
	}
	if raw == "false" {
		return false
	}
	if n, err := strconv.ParseInt(raw, 10, 64); err == nil {
		return n
	}
	return raw
}
