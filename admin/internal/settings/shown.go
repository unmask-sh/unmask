package settings

import (
	"cmp"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"
)

// credentialValueRE: a value that is a credential on its own.  The user:pass@
// of a URL; the hook paths of Slack, Discord, Mattermost / Rocket.Chat and
// Microsoft Teams; a credential named in a query string.
var credentialValueRE = regexp.MustCompile(`(?i)(://[^/\s@]+:[^/\s@]+@|hooks\.slack\.com/services/|discord(?:app)?\.com/api/webhooks/|webhook\.office\.com/|/hooks/[A-Za-z0-9]|[?&](?:token|key|secret|api_key|apikey|password|passwd|pass|auth|sig|signature|access_token)=)`)

// IsCredentialValue reports whether a value has a credential in it, whatever
// setting it stands under: beside the fields that are one (IsSecretField), an
// address typed into any other can carry a password or a token.
func IsCredentialValue(v string) bool { return credentialValueRE.MatchString(v) }

// ErrNoSetting: a key that names no setting.
var ErrNoSetting = errors.New("no setting")

// Shown is s as YAML for a person to read, in the order of config.yml, with no
// credential in it: the fields that hold one are masked where they are set
// (WithSecretsRedacted), and so is an address with a password or a token in it,
// whatever setting it stands under.
//
// With keys, that part of it alone, each key a place in config.yml ("rate_limit",
// "nginx.custom_rules") and shown under the keys above it.  unset names the
// ones that are settings and have no value in s.  A key that is no setting is
// an ErrNoSetting, which says what there is.
func Shown(s Settings, keys []string) (text string, unset []string, err error) {
	body, err := MarshalYAML(s.WithSecretsRedacted())
	if err != nil {
		return "", nil, err
	}
	var doc yaml.Node
	if err := yaml.Unmarshal([]byte(body), &doc); err != nil {
		return "", nil, err
	}
	all := doc.Content[0]
	maskCredentialValues(all)
	if len(keys) > 0 {
		picked := map[*yaml.Node]bool{}
		for _, key := range keys {
			n, err := settingAt(all, key)
			if err != nil {
				return "", nil, err
			}
			if n == nil {
				unset = append(unset, key)
			} else {
				picked[n] = true
			}
		}
		if all = onlyPicked(all, picked); len(all.Content) == 0 {
			return "", unset, nil
		}
	}
	out, err := yaml.Marshal(all)
	return string(out), unset, err
}

// maskCredentialValues masks the addresses in the tree that have a credential
// in them.  An address only: a pattern for a path of the site's own ("^/hooks/")
// is none.
func maskCredentialValues(n *yaml.Node) {
	if n.Kind == yaml.ScalarNode && strings.Contains(n.Value, "://") && IsCredentialValue(n.Value) {
		n.SetString(redactedSecret)
		n.Style = yaml.SingleQuotedStyle // as the other masks are written
	}
	for _, c := range n.Content {
		maskCredentialValues(c)
	}
}

// settingAt finds the value of a setting by its place in config.yml; nil for a
// setting the file does not have.  What there is comes from the settings' own
// types, since a section that is not in use is not written.
func settingAt(all *yaml.Node, key string) (*yaml.Node, error) {
	t, n, rest, above := reflect.TypeFor[Settings](), all, key, ""
	no := func(why string) error { return fmt.Errorf("%w %q: %s", ErrNoSetting, key, why) }
	if key == "" {
		return nil, no("the key is empty")
	}
	for rest != "" {
		var name string
		var next reflect.Type
		switch t.Kind() {
		case reflect.Struct:
			fields := yamlFields(t)
			i := slices.IndexFunc(fields, func(f yamlField) bool { return firstKey(rest, f.name) })
			if i < 0 {
				var names []string
				for _, f := range fields {
					names = append(names, f.name)
				}
				if above == "" {
					return nil, no("the sections are " + strings.Join(names, ", "))
				}
				return nil, no(fmt.Sprintf("%s has %s", above, strings.Join(names, ", ")))
			}
			name, next = fields[i].name, fields[i].typ
		case reflect.Map:
			// The names are the operator's, a site's with dots in them.
			var names []string
			for i := 0; n != nil && i < len(n.Content); i += 2 {
				names = append(names, n.Content[i].Value)
			}
			slices.SortFunc(names, func(a, b string) int { return cmp.Compare(len(b), len(a)) })
			i := slices.IndexFunc(names, func(name string) bool { return firstKey(rest, name) })
			if i < 0 {
				if len(names) == 0 {
					return nil, no(above + " has nothing in it")
				}
				slices.Sort(names)
				return nil, no(fmt.Sprintf("%s has %s", above, strings.Join(names, ", ")))
			}
			name, next = names[i], t.Elem()
		case reflect.Slice:
			return nil, no(above + " is a list, and is shown as a whole")
		default:
			return nil, no(above + " has nothing under it")
		}
		n = childOf(n, name)
		above = strings.TrimPrefix(above+"."+name, ".")
		rest = strings.TrimPrefix(rest[len(name):], ".")
		for t = next; t.Kind() == reflect.Pointer; {
			t = t.Elem()
		}
	}
	return n, nil
}

// firstKey: whether the dotted path begins with the key.
func firstKey(path, key string) bool { return path == key || strings.HasPrefix(path, key+".") }

// childOf is the value of a key in a mapping, nil for none.
func childOf(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

// onlyPicked is the mapping with the picked values alone, each under its keys.
func onlyPicked(n *yaml.Node, picked map[*yaml.Node]bool) *yaml.Node {
	out := &yaml.Node{Kind: yaml.MappingNode, Tag: n.Tag}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		if !picked[v] {
			if v.Kind != yaml.MappingNode {
				continue
			}
			if v = onlyPicked(v, picked); len(v.Content) == 0 {
				continue
			}
		}
		out.Content = append(out.Content, k, v)
	}
	return out
}

type yamlField struct {
	name string
	typ  reflect.Type
}

// yamlFields are the keys of a struct as config.yml has them, in its order.
func yamlFields(t reflect.Type) (out []yamlField) {
	for i := range t.NumField() {
		f := t.Field(i)
		tag := strings.Split(f.Tag.Get("yaml"), ",")
		switch {
		case !f.IsExported() || tag[0] == "-":
		case tag[0] != "":
			out = append(out, yamlField{tag[0], f.Type})
		case f.Type.Kind() == reflect.Struct && slices.Contains(tag, "inline"):
			out = append(out, yamlFields(f.Type)...)
		}
	}
	return out
}
