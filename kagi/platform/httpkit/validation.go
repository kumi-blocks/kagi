package httpkit

import (
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/kumi-blocks/libs/kumi-core/go/ids"
)

func (f *FieldErrors) CheckLength(field, value string, minLength, maxLength int) {
	if n := utf8.RuneCountInString(value); n < minLength || n > maxLength {
		f.Add(field, "must have between "+strconv.Itoa(minLength)+" and "+strconv.Itoa(maxLength)+" characters")
	}
}

func (f *FieldErrors) CheckPattern(field, value string, pattern *regexp.Regexp) {
	if !pattern.MatchString(value) {
		f.Add(field, "must match "+pattern.String())
	}
}

func (f *FieldErrors) CheckOneOf(field, value string, allowed ...string) {
	if !slices.Contains(allowed, value) {
		f.Add(field, "must be one of "+strings.Join(allowed, ", "))
	}
}

func ReadPathID(r *http.Request, name string) (ids.UUID, error) {
	id, err := ids.Parse(r.PathValue(name))
	if err != nil {
		var problems FieldErrors
		problems.Add(name, "must be a UUID")
		return ids.Nil, problems.ToError()
	}
	return id, nil
}
