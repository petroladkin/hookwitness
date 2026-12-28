package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/petroladkin/hookwitness/internal/catch"
	"github.com/petroladkin/hookwitness/internal/emulate"
	"github.com/petroladkin/hookwitness/internal/report"
	"github.com/petroladkin/hookwitness/internal/store"
)

// patchEndpoint moves an endpoint to another path, validated as the UI
// validates a new one; its requests and behaviour stay.
func (h *Handler) patchEndpoint(w http.ResponseWriter, r *http.Request) {
	ep, ok := h.endpoint(w, r)
	if !ok {
		return
	}
	if receiverRefused(w, r, ep.Config) {
		return
	}
	var in struct {
		Path      *string         `json:"path"`
		Enabled   *bool           `json:"enabled"`
		Retention json.RawMessage `json:"retention"`
	}
	if !decode(w, r, &in, false) {
		return
	}
	// Judged again on what is stored now: a sender can hold the body back
	// until the endpoint has a receiver.
	if ep, ok = h.endpoint(w, r); !ok || receiverRefused(w, r, ep.Config) {
		return
	}
	if in.Path == nil && in.Enabled == nil && in.Retention == nil {
		WriteError(w, http.StatusUnprocessableEntity, "invalid", "give the new path, enabled, retention, or several", "path")
		return
	}
	var pruned *int
	if in.Retention != nil {
		// Checked before anything changes: an invalid policy changes nothing.
		if _, err := parseRetention(in.Retention); err != nil {
			WriteError(w, http.StatusUnprocessableEntity, "invalid", err.Error(), "retention")
			return
		}
	}
	var c store.EndpointChange
	if in.Path != nil {
		p := strings.TrimSpace(*in.Path)
		if msg := catch.CheckPath(h.o.Reserved, p); msg != "" {
			WriteError(w, http.StatusUnprocessableEntity, "invalid", msg, "path")
			return
		}
		if p != ep.Path {
			c.Path = &p
		}
	}
	if in.Enabled != nil && *in.Enabled != ep.Enabled {
		c.Enabled = in.Enabled
	}
	if c.Path != nil || c.Enabled != nil {
		err := h.store.UpdateEndpoint(r.Context(), ep.ID, c)
		if errors.Is(err, store.ErrDuplicatePath) {
			WriteError(w, http.StatusConflict, "duplicate_path", *c.Path+" is already an endpoint.", "path")
			return
		}
		if errors.Is(err, store.ErrNotFound) {
			WriteError(w, http.StatusNotFound, "not_found", fmt.Sprintf("no endpoint %d", ep.ID), "")
			return
		}
		if err != nil {
			h.fail(w, "change endpoint", err)
			return
		}
	}
	if c.Path != nil {
		h.log.Info("endpoint moved", logAttrs(r, "from", ep.Path, "to", *c.Path, "via", "api")...)
	}
	if c.Enabled != nil {
		h.log.Info("endpoint turned "+onOff(*c.Enabled), logAttrs(r, "path", ep.Path, "via", "api")...)
	}
	if in.Retention != nil {
		n, ok := h.patchRetention(w, r, ep.ID, in.Retention)
		if !ok {
			return
		}
		pruned = &n
	}
	ep2, err := h.store.Endpoint(r.Context(), ep.ID)
	if err != nil {
		h.fail(w, "endpoint", err)
		return
	}
	v := h.endpointView(r, ep2)
	v.ToPrune = pruned
	writeJSON(w, http.StatusOK, v)
}

func (h *Handler) writeEndpoint(w http.ResponseWriter, r *http.Request, id int64) {
	ep, err := h.store.Endpoint(r.Context(), id)
	if err != nil {
		h.fail(w, "endpoint", err)
		return
	}
	writeJSON(w, http.StatusOK, h.endpointView(r, ep))
}

// deleteEndpoint removes an endpoint and its requests.
func (h *Handler) deleteEndpoint(w http.ResponseWriter, r *http.Request) {
	ep, ok := h.endpoint(w, r)
	if !ok {
		return
	}
	if receiverRefused(w, r, ep.Config) {
		return
	}
	if err := h.store.DeleteEndpoint(r.Context(), ep.ID); err != nil && !errors.Is(err, store.ErrNotFound) {
		h.fail(w, "delete endpoint", err)
		return
	}
	h.log.Info("endpoint deleted", logAttrs(r, "path", ep.Path, "via", "api")...)
	w.WriteHeader(http.StatusNoContent)
}

// clearRequests removes every request an endpoint keeps; numbering goes on.
func (h *Handler) clearRequests(w http.ResponseWriter, r *http.Request) {
	ep, ok := h.endpoint(w, r)
	if !ok {
		return
	}
	if err := h.store.ClearRequests(r.Context(), ep.ID); err != nil {
		h.fail(w, "clear", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// resetCounter starts the rules' count and clock again ("every 3rd" counts
// from here, "first 30 s" from the next request) and clears their state.
func (h *Handler) resetCounter(w http.ResponseWriter, r *http.Request) {
	ep, ok := h.endpoint(w, r)
	if !ok || !decode(w, r, &struct{}{}, true) {
		return
	}
	// Judged again on what is stored now: a sender can hold the body back
	// until the endpoint has a receiver.
	if ep, ok = h.endpoint(w, r); !ok || receiverRefused(w, r, ep.Config) {
		return
	}
	if err := h.store.ResetCounter(r.Context(), ep.ID); err != nil {
		h.fail(w, "reset counter", err)
		return
	}
	h.writeEndpoint(w, r, ep.ID)
}

// recheck verifies the kept requests again with the current checks,
// secrets and schemas, as the UI's Re-check does.
func (h *Handler) recheck(w http.ResponseWriter, r *http.Request) {
	ep, ok := h.endpoint(w, r)
	if !ok || !decode(w, r, &struct{}{}, true) {
		return
	}
	n, err := catch.Recheck(r.Context(), h.store, ep, h.o.Keyring)
	if err != nil {
		h.fail(w, "re-check", err)
		return
	}
	h.live.Publish(ep.ID)
	h.log.Info("verdicts re-checked", logAttrs(r, "path", ep.Path, "requests", n, "via", "api")...)
	writeJSON(w, http.StatusOK, map[string]int{"rechecked": n})
}

// rawBody returns a request's body exactly as received, with the
// Content-Type the sender gave it, but always as a download in a sandbox:
// whatever a sender sent must never run as a page of this origin.
func (h *Handler) rawBody(w http.ResponseWriter, r *http.Request) {
	id, ok := pathID(r, "id")
	if !ok {
		WriteError(w, http.StatusNotFound, "not_found", "no request "+r.PathValue("id"), "")
		return
	}
	req, err := h.store.Request(r.Context(), id)
	if errors.Is(err, store.ErrNotFound) {
		WriteError(w, http.StatusNotFound, "not_found", fmt.Sprintf("no request %d", id), "")
		return
	}
	if err != nil {
		h.fail(w, "body", err)
		return
	}
	if req.BodyDropped {
		WriteError(w, http.StatusNotFound, "not_kept", store.DroppedReason, "")
		return
	}
	if req.TooLarge {
		WriteError(w, http.StatusNotFound, "not_kept", "the body was over the limit and was not kept", "")
		return
	}
	ct := "application/octet-stream"
	for _, hd := range req.Headers {
		if strings.EqualFold(hd.Name, "Content-Type") {
			if _, _, err := mime.ParseMediaType(hd.Value); err == nil {
				ct = hd.Value
			}
			break
		}
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="request-%d.body"`, req.ID))
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'")
	w.Header().Set("Content-Length", strconv.Itoa(len(req.Body)))
	w.Write(req.Body)
}

// report writes a register's report (an endpoint's, or with unmatched the
// Unmatched register's) with the UI dialog's parameters.
//
// setup is the endpoint's behaviour, shown when the query asks for it; nil
// for the Unmatched register.
func (h *Handler) report(w http.ResponseWriter, r *http.Request, reg int64, path string, setup *emulate.Config) {
	rq, err := report.ParseQuery(r.URL.Query())
	var fe *report.FieldError
	if errors.As(err, &fe) {
		WriteError(w, http.StatusUnprocessableEntity, "invalid", fe.Message, fe.Field)
		return
	}
	now := time.Now().UTC()
	o := report.Options{
		Endpoint: path, Selection: rq.Words, From: rq.Selection.From, To: rq.Selection.To,
		Mask: rq.Mask, Version: h.o.Version, Generated: now, NoImages: rq.NoImages, Fonts: h.o.Fonts,
		Exchange: h.store.ForwardOf,
	}
	if k, err := h.store.KeptState(r.Context(), reg); err == nil {
		o.Pruned = &report.Pruned{NormalUntil: k.NormalAt, AnomaliesUntil: k.AnomalyAt, Pinned: k.Pinned}
	}
	if rq.Setup {
		o.Setup = setup
	}
	src := func(ctx context.Context, withBody bool, through int64, fn func(store.Request) error) error {
		s := rq.Selection
		s.Through = through
		return h.store.EachSelected(ctx, reg, s, withBody, fn)
	}
	out := report.NewLazy(w, func() {
		w.Header().Set("Content-Type", rq.Format.ContentType())
		w.Header().Set("Content-Disposition", `attachment; filename="`+report.FileName(path, now, rq.Format)+`"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
	})
	if err := report.Write(r.Context(), out, rq.Format, o, src); err != nil {
		h.log.Error("report", "endpoint", path, "err", err)
		if !out.Written() { // nothing sent yet: an error, not an empty file
			WriteError(w, http.StatusInternalServerError, "internal", "the report could not be made", "")
		}
		// otherwise the status is sent; the download ends short
	}
}

func (h *Handler) endpointReport(w http.ResponseWriter, r *http.Request) {
	ep, ok := h.endpoint(w, r)
	if !ok {
		return
	}
	cfg, err := emulate.Parse(ep.Config)
	if err != nil {
		h.fail(w, "report", err)
		return
	}
	h.report(w, r, ep.ID, ep.Path, &cfg)
}

func (h *Handler) unmatchedReport(w http.ResponseWriter, r *http.Request) {
	h.report(w, r, store.Unmatched, "", nil)
}

// onOff names an endpoint's state as the UI and the logs say it.
func onOff(enabled bool) string {
	if enabled {
		return "on"
	}
	return "off"
}
