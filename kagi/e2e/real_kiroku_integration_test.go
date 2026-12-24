//go:build integration

package e2e

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/kumi-blocks/libs/kumi-core/go/ids"
	"github.com/kumi-blocks/libs/kumi-events/go/actorfact"
	"github.com/kumi-blocks/libs/kumi-events/go/cloudevent"
	"github.com/kumi-blocks/libs/kumi-store/go/outbox"
	"github.com/kumi-blocks/libs/kumi-tenancy/go/tenancy"
	"github.com/kumi-blocks/libs/kumi-testkit/go/kafkatest"
	"github.com/kumi-blocks/libs/kumi-testkit/go/pgtest"
	"github.com/kumi-blocks/libs/kumi-testkit/go/tenanttest"
	"github.com/twmb/franz-go/pkg/kadm"
	"github.com/twmb/franz-go/pkg/kgo"
)

// kirokuSourceEnv is the Kiroku repository the test builds.
const kirokuSourceEnv = "KAGI_E2E_KIROKU_DIR"

const (
	kuraTopic        = "kura.transaction.v1"
	namesCheckedLine = "actor names checked"
)

// TestTheTrailNamesWhoActsInTheKura has Kagi and a real Kiroku agree on the names (ADR 27): the trail shows the person and
// the app of an entry of the Kura, whose events carry no name. The names from before are published at the start, once, and
// the one of who is removed goes away.
func TestTheTrailNamesWhoActsInTheKura(t *testing.T) {
	source := os.Getenv(kirokuSourceEnv)
	if source == "" {
		t.Skipf("set %s to the Kiroku repository", kirokuSourceEnv)
	}
	bff := startConsoleBFF(t)
	f := startForkWith(context.Background(), t, forkOptions{env: append(resetEnv("env"), "KAGI_CONSOLE_JWKS_URI="+bff.jwks)})
	operator := enterOperator(t, f, bff)
	acme, other := ids.NewV7(), ids.NewV7()
	for _, tenant := range []ids.UUID{acme, other} {
		callAPI(t, f.api, issueKanriToken(t, f), http.MethodPut, "/v1/tenants/"+tenant.String(), `{"status":"active","products":["kura","kiroku"],"version":1}`, http.StatusOK, nil)
	}
	admin := inviteAdmin(t, f, bff, operator, acme, "admin@acme.test")
	var ana struct {
		ID string `json:"user_id"`
	}
	callKagiAs(t, f, admin.personAPI, http.MethodPost, "/v1/users", `{"username":"ana","display_name":"Ana Souza","email":"ana@acme.test"}`, http.StatusCreated, &ana)
	var erp appCredentials
	callKagiAs(t, f, admin.personAPI, http.MethodPost, "/v1/apps", `{"name":"ERP","scopes":["`+kuraScope+`"]}`, http.StatusCreated, &erp)

	kiroku := startRealKiroku(t, f, source, acme, other)
	person := cloudevent.Actor{ID: ana.ID, Type: cloudevent.ActorUser}
	app := cloudevent.Actor{ID: erp.ClientID, Type: cloudevent.ActorApp}
	publishTransactions(t, f, acme, person, app)

	trail := f
	trail.api = kiroku.api
	grant := bff.refreshToken(t, f, admin.session.clientID, admin.session.grant.RefreshToken, "urn:kumi:kiroku", admin.session.key)
	reader := personAPI{token: grant.AccessToken, key: admin.session.key}
	for actor, name := range map[string]string{ana.ID: "Ana Souza", erp.ClientID: "ERP"} {
		waitFor(t, "the trail to name "+name, func() error {
			var entries struct {
				Data []struct {
					Action string `json:"action"`
					Actor  struct {
						Label string `json:"label"`
					} `json:"actor"`
				} `json:"data"`
			}
			callKagiAs(t, trail, reader, http.MethodGet, "/kiroku/v1/entries?source=kura&actor="+url.QueryEscape(actor), "", http.StatusOK, &entries)
			if len(entries.Data) != 1 || entries.Data[0].Actor.Label != name {
				return fmt.Errorf("entries of %s = %+v", actor, entries.Data)
			}
			return nil
		})
	}

	// what Kagi remembers is gone, as in an installation from before it published names
	execEngineSQL(t, f, "DELETE FROM kumi_identity.actor_names")
	for start := range 2 {
		checked := countLogLines(t, f, namesCheckedLine)
		f.restart(t)
		waitFor(t, "the names to be checked", func() error {
			if countLogLines(t, f, namesCheckedLine) == checked {
				return errNotYet
			}
			return nil
		})
		waitFor(t, "the names from before to be published once", func() error {
			if facts := listActorFacts(t, f, ana.ID); len(facts) != 2 {
				return fmt.Errorf("start %d: facts of ana = %v", start, facts)
			}
			return nil
		})
	}

	checkRemovedPersonLosesTheName(t, f, bff, operator, kiroku, other)
}

// checkRemovedPersonLosesTheName cancels the invitation of a person who accepted it and never entered.
func checkRemovedPersonLosesTheName(t *testing.T, f startedFork, bff consoleBFF, operator personAPI, kiroku realKiroku, tenant ids.UUID) {
	t.Helper()
	const email = "bia@other.test"
	path := "/v1/tenants/" + tenant.String() + "/invitations"
	var invited invitation
	callKagiAs(t, f, operator, http.MethodPost, path, `{"username":"bia","display_name":"Bia Lima","email":"`+email+`"}`, http.StatusCreated, &invited)
	bff.signIn(t, f, "invitation/accept", inviteeIP, map[string]any{
		"invitation_token": readInvitationToken(t, readMail(t, f.mailpit, email)), "new_password": userPassword,
	}).expect(t, http.StatusNoContent, "")
	waitForLabel := func(want string) {
		t.Helper()
		waitFor(t, "Kiroku to have the label "+want, func() error {
			if label := kiroku.readLabel(t, invited.ID); label != want {
				return fmt.Errorf("label = %q", label)
			}
			return nil
		})
	}
	waitForLabel("directory:Bia Lima")
	callKagiAs(t, f, operator, http.MethodPost, path+"/"+invited.ID+"/cancel", "", http.StatusOK, nil)
	waitForLabel("forgotten:")
}

type realKiroku struct {
	api, adminDB string
}

// startRealKiroku runs the API and the ingest of Kiroku, with the trail of the tenants on.
func startRealKiroku(t *testing.T, f startedFork, source string, tenants ...ids.UUID) realKiroku {
	t.Helper()
	ctx := context.Background()
	pg, err := pgtest.Start(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pg.Terminate)
	const jobsRole = "kiroku_jobs"
	if err = pg.Exec(ctx, "CREATE ROLE "+jobsRole+" LOGIN NOSUPERUSER NOBYPASSRLS PASSWORD '"+jobsRole+"'"); err != nil {
		t.Fatal(err)
	}
	db, err := pg.CreateDatabase(ctx, "kiroku")
	if err != nil {
		t.Fatal(err)
	}
	if err = f.broker.CreateTopics(ctx, 1, kuraTopic); err != nil {
		t.Fatal(err)
	}
	registry := tenanttest.NewExtensionFixture("kiroku", 0)
	for _, id := range tenants {
		registry.AddTenant(tenancy.Tenant{ID: id})
	}
	tenantsFile := filepath.Join(t.TempDir(), "tenants.json")
	if err = registry.WriteFile(tenantsFile); err != nil {
		t.Fatal(err)
	}
	api := startService(t, f, realService{
		name: "kiroku", source: source, main: "./cmd/platform-kiroku", audience: "kiroku", tenantsFile: tenantsFile,
		env: []string{
			"DATABASE_URL=" + db.AppURL, "DATABASE_MIGRATION_URL=" + db.AdminURL, "DATABASE_APP_ROLE=" + pgtest.AppRole,
			"DATABASE_JOBS_ROLE=" + jobsRole, "KIROKU_WORKERS=ingest", "KIROKU_TOPICS=" + kuraTopic, "RATELIMIT_BACKEND=memory",
		},
	})
	return realKiroku{api: api, adminDB: db.AdminURL}
}

// readLabel answers where the label comes from and the label, as Kiroku keeps them.
func (k realKiroku) readLabel(t *testing.T, actorID string) string {
	t.Helper()
	conn, err := pgx.Connect(t.Context(), k.adminDB)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	rows, err := conn.Query(t.Context(), "SELECT source || ':' || label FROM kiroku_kiroku.actor_labels WHERE actor_id = $1", actorID)
	if err != nil {
		t.Fatal(err)
	}
	labels, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if len(labels) == 0 {
		return ""
	}
	return labels[0]
}

// publishTransactions publishes a transaction of each actor in the envelope the Kura uses.
func publishTransactions(t *testing.T, f startedFork, tenant ids.UUID, actors ...cloudevent.Actor) {
	t.Helper()
	client, err := kgo.NewClient(kgo.SeedBrokers(f.broker.Seeds...))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	for _, actor := range actors {
		headers, err := cloudevent.BuildHeaders(t.Context(), actor)
		if err != nil {
			t.Fatal(err)
		}
		id := ids.NewV7()
		record, err := cloudevent.BuildRecord("/kura", outbox.Message{
			ID: ids.NewV7(), TenantID: tenant, AggregateType: "transaction", AggregateID: id.String(), AggregateVersion: 1,
			EventType: "kura.transaction.created.v1", Topic: kuraTopic, Headers: headers, CreatedAt: time.Now(),
			Payload: []byte(`{"id":"` + id.String() + `","status":"posted"}`),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err = client.ProduceSync(t.Context(), record).FirstErr(); err != nil {
			t.Fatal(err)
		}
	}
}

// listActorFacts answers the types of the facts of the actor on the topic, up to its end now.
func listActorFacts(t *testing.T, f startedFork, actorID string) []string {
	t.Helper()
	topic := actorfact.BuildTopic("kagi")
	client, err := kgo.NewClient(kgo.SeedBrokers(f.broker.Seeds...), kgo.ConsumeTopics(topic), kgo.ConsumeResetOffset(kgo.NewOffset().AtStart()))
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	ends, err := kadm.NewClient(client).ListEndOffsets(ctx, topic)
	if err != nil {
		t.Fatal(err)
	}
	remaining := int64(0)
	ends.Each(func(o kadm.ListedOffset) { remaining += o.Offset })
	var types []string
	for remaining > 0 {
		fetches := client.PollFetches(ctx)
		if ctx.Err() != nil {
			t.Fatalf("the topic %s was not read to its end", topic)
		}
		for _, record := range fetches.Records() {
			remaining--
			if headers := kafkatest.ReadHeaders(record); headers[cloudevent.HeaderSubject] == actorID {
				types = append(types, headers[cloudevent.HeaderType])
			}
		}
	}
	return types
}
