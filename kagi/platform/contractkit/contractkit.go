package contractkit

import (
	"time"

	"github.com/google/uuid"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-core/go/page"

	identityrest "github.com/kumi-blocks/kagi/kagi/api/gen/go/identity/v1/rest"
)

func ToID(id ids.UUID) identityrest.Id {
	return uuid.UUID(id)
}

func ToPage(info page.Info) identityrest.Page {
	return identityrest.Page{HasMore: info.HasMore, NextCursor: info.NextCursor}
}

func ToTimestamp(t time.Time) time.Time {
	return t.UTC().Truncate(time.Millisecond)
}

func ToOptional(value string) *string {
	if value == "" {
		return nil
	}
	return &value
}

func FromOptional(value *string) string {
	if value == nil {
		return ""
	}
	return *value
}
