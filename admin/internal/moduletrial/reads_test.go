package moduletrial

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// What the module takes from nginx, as its source has it: the members it
// reads, by the names of its variables, and the functions and macros it uses
// (a macro is a read of a member as well: ngx_http_get_module_ctx is r->ctx).
// Each is behind one of the answers of questions.go.
const (
	readsOfNginx = `
		c->addr_text.data c->addr_text.len c->family c->log c->pool c->sockaddr c->u.in.mask c->u.in6.mask.s6_addr
		cf->pool cln->data cln->handler cln->next cmcf->phases cmcf->servers.elts cmcf->servers.nelts cycle->log
		file.fd file.log file.name.data file.name.len gv->data gv->len gv->not_found ngx_cycle->log
		part->elts part->nelts part->next
		r->connection r->connection->addr_text r->connection->addr_text.data r->connection->addr_text.len
		r->connection->log r->connection->quic r->connection->sockaddr r->connection->ssl r->connection->ssl->connection
		r->headers_in.headers.part r->pool r->pool->cleanup sscf->ssl.ctx
		v->data v->flags v->get_handler v->len v->name v->name.len v->no_cacheable v->not_found v->valid
		var->data var->flags var->get_handler vv->data vv->len vv->not_found vv->valid`
	callsOfNginx = `
		ngx_alloc ngx_array_push ngx_close_file ngx_conf_log_error ngx_cpymem ngx_create_pool ngx_destroy_pool
		ngx_fd_info ngx_file_info ngx_file_mtime ngx_file_size ngx_file_uniq ngx_free ngx_hash_key
		ngx_http_add_variable ngx_http_conf_get_module_main_conf ngx_http_cycle_get_module_main_conf
		ngx_http_finalize_request ngx_http_get_indexed_variable ngx_http_get_module_ctx
		ngx_http_get_module_main_conf ngx_http_get_variable ngx_http_get_variable_index ngx_http_internal_redirect
		ngx_http_set_ctx ngx_log_error ngx_memcpy ngx_memzero ngx_open_file ngx_palloc ngx_pcalloc ngx_pnalloc
		ngx_pool_cleanup_add ngx_ptocidr ngx_qsort ngx_read_file ngx_sprintf ngx_ssl_get_connection ngx_string
		ngx_strlchr ngx_strlen ngx_strncasecmp ngx_strncmp ngx_time`
)

// TestTheTrialKnowsWhatTheModuleReads fails when the module's source has
// learned to read something new of nginx.  A trial that does not ask for it
// would let a module through that reads it at the wrong place, on every host
// whose nginx is newer than its package: see that a question of questions.go
// goes wrong when that member is somewhere else, then add it here.
func TestTheTrialKnowsWhatTheModuleReads(t *testing.T) {
	b, err := os.ReadFile(filepath.Join("..", "..", "..", "nginx-module", "src", "ngx_http_unmask_module.c"))
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?s)/\*.*?\*/`).ReplaceAllString(string(b), " ")
	src = regexp.MustCompile(`"(\\.|[^"\\])*"`).ReplaceAllString(src, `""`)
	compare := func(what, known string, found []string) {
		slices.Sort(found)
		found = slices.Compact(found)
		list := strings.Fields(known)
		for _, f := range found {
			if !slices.Contains(list, f) {
				t.Errorf("%s: %s is new", what, f)
			}
		}
		for _, k := range list {
			if !slices.Contains(found, k) {
				t.Errorf("%s: %s is no longer there", what, k)
			}
		}
	}

	var reads []string
	roots := map[string]bool{}
	for _, k := range strings.Fields(readsOfNginx) {
		roots[k[:strings.IndexAny(k, "-.")]] = true
	}
	for _, m := range regexp.MustCompile(`\b([a-z_]\w*)(?:\s*(?:->|\.)\s*[a-z_]\w*)+`).FindAllStringSubmatch(src, -1) {
		if roots[m[1]] {
			reads = append(reads, strings.Join(strings.Fields(m[0]), ""))
		}
	}
	compare("a member read", readsOfNginx, reads)

	var calls []string
	for _, m := range regexp.MustCompile(`\b(ngx_\w+)\s*\(`).FindAllStringSubmatch(src, -1) {
		if !strings.HasPrefix(m[1], "ngx_unmask_") && !strings.HasPrefix(m[1], "ngx_http_unmask_") {
			calls = append(calls, m[1])
		}
	}
	compare("a function or macro", callsOfNginx, calls)
}
