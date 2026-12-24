# Kagi

O Kagi (鍵, chave) é o serviço de identidade da Kumi. Ele emite os tokens que todo serviço da Kumi aceita (os produtos Kura e Mamori, as extensões Nagare e Kiroku, o Kanri) e guarda as pessoas, os apps, os profiles e as políticas de login de cada tenant. O console (Mado) entra e administra o tenant pela API `/v1` do Kagi.

## Objetivo

- Ser o único emissor de token da Kumi: OAuth 2.0 e OIDC, com `aud` por recurso, DPoP nos escopos de dinheiro, e `amr` e `auth_time` com a MFA (ADRs 16 e 40).
- Dar ao console uma API de login: descoberta pelo email, senha, MFA, SSO do tenant e recuperação de senha (ADRs 30 e 34).
- Guardar a identidade de cada tenant: pessoas, apps M2M, profiles, escopos, domínios verificados, provedores de SSO, lista de IPs e marca (ADRs 26, 29 e 32).
- Publicar os fatos de auditoria para o Kiroku (ADR 23), e as revogações e a rotação das chaves para os outros serviços.
- Guardar no `audit_log` as mudanças de identidade e acesso de cada tenant: com o Kiroku desligado, é o único registro delas (ADR 41).

O Kagi não tem frontend nem página de login. Ele não decide plano nem cota: o Kanri manda o estado de cada tenant por `PUT /v1/tenants/{tenant_id}`, e só ele passa: o escopo `kagi:tenants:apply` aceita apenas `service:kanri`. O campo `products` traz os produtos contratados e as extensões disponíveis, ligadas ou não (só `kiroku` na conta de um cliente BYOC). Ligar ou desligar uma extensão não muda profiles nem escopos. O tenant da plataforma vem da configuração, e essa rota o recusa com 409.

Nenhuma rota cria um app em outro tenant. A plataforma convida o primeiro admin de um cliente em `/v1/tenants/{tenant_id}/invitations` (ADR 42), e é ele quem cria os apps do próprio tenant em `POST /v1/apps`.

O convite é um link de uso único que o Kagi manda para o email da pessoa. Ela escolhe a senha na página do console (`/accept-invitation`), e só então passa a existir no tenant, como `tenant-admin`. Nem a resposta da API, nem a trilha, nem o log têm o link: o Kagi guarda só o hash do token. Um tenant tem um convite por vez, e um novo cancela o anterior, junto com a pessoa que o aceitou e ainda não entrou. Sem provedor de email a rota responde 409 (`KAGI-0048`), e um envio recusado desfaz o convite (`KAGI-0008`).

Convidar, reenviar e cancelar funcionam só até alguém entrar no tenant, por senha ou por SSO. O Kagi grava a primeira entrada uma vez em `tenants.entered_at`, e dali em diante responde 409 (`KAGI-0047`), mesmo que a pessoa seja desativada ou removida. Na subida, o Kagi encerra as senhas temporárias que a plataforma emitia antes dos convites: quem nunca entrou é removido, e o mesmo email pode ser convidado de novo.

O Kagi não cria app de uso geral em nenhum tenant, nem no da plataforma: todo app é de quem o criou ou de um serviço da Kumi. Uma automação de uma instalação BYOC usa um app que o admin dela cria.

## Origem

O Kagi é um fork do [Casdoor](https://github.com/casdoor/casdoor) v4.29.0, sob a licença Apache 2.0 (`LICENSE`). O código do Casdoor é do Kagi: onde a Kumi precisa de outro comportamento, ele muda no lugar (ADR 31). A superfície pública é a `/v1` e o protocolo OAuth e OIDC. O resto do Casdoor responde 404 (`routers/kumi.go`). O motor só lê a credencial de quem chama no cabeçalho `Authorization`, e ela vale só para aquela requisição: a senha de uma pessoa só entra pelas rotas `/v1/sign-in`, com os limites delas. As decisões do fork estão nos ADRs [06](https://github.com/kumi-blocks/architecture/blob/develop/adr/06-kagi-e-o-fork.md), [14](https://github.com/kumi-blocks/architecture/blob/develop/adr/14-kagi-v1-completa-e-binario-enxuto.md) e [31](https://github.com/kumi-blocks/architecture/blob/develop/adr/31-kagi-construido-sobre-o-casdoor.md).

## Onde fica cada coisa

| Caminho | O que é |
|---|---|
| `kagi/identity` | o domínio da Kumi: comandos, consultas, `httpapi` da `/v1`, catálogo de escopos, códigos `KAGI-*` |
| `kagi/platform` | subida (`bootstrap`) e migrações (`migrate`) |
| `kagi/migrations` | as migrações goose do schema da Kumi e o [modelo do banco](kagi/migrations/README.md) |
| `kagi/api/openapi/kagi.v1.yaml` | o contrato da `/v1`, gerado do código |
| `kagi/api/openapi/kagi.v1.access.csv` | a matriz de acesso, gerada do contrato: quem passa em cada rota |
| `kagi/e2e` | o e2e do fork sobre Postgres e Kafka em Testcontainers |
| `kumi` | a porta de chaves, os claims, a MFA, a senha e o envio de mensagens |
| `object`, `controllers`, `routers` | o motor herdado do Casdoor, com as mudanças da Kumi no lugar |

## API

A `/v1` tem estes grupos: `apps`, `audit`, `branding`, `identity-domains`, `identity-providers`, `ip-allowlist`, `keys`, `messaging`, `mfa-policy`, `password-policy`, `password-recovery`, `profiles`, `scopes`, `sign-in`, `sign-in-policy`, `system-settings`, `tenants` e `users`. A página `/v1/docs` serve o contrato (`KAGI_API_DOCS`).

O contrato sai do código (ADR 10). `TestCommittedSpecIsWhatTheCodeServes` falha quando `kagi/api/openapi/kagi.v1.yaml` diverge do que o código serve.

O catálogo de escopos do Kura, do Mamori, do Nagare, do Kiroku e do Kanri sai do bloco `x-kumi-scopes` do contrato de cada um (ADR 32). `make contracts` regrava os arquivos de `kagi/identity/adapters/catalog/products`, e `make contracts-check` falha quando eles divergem. Os dois leem os contratos em `PRODUCTS_DIR` (padrão `..`).

Um escopo declara no contrato quem pode usá-lo (`callers`), em que tenant (`tenant`: `own`, `customers` ou `installation`) e o que ele concede a outro (`grants`), além das marcas (ADR 42). Um bloco declara isso em todos os escopos ou em nenhum, e o leitor recusa uma regra quebrada ou um serviço que o Kagi não conhece.

Os escopos do próprio Kagi ficam em `kagi/identity/adapters/catalog/scopes.yaml`, e o contrato do Kagi os publica no mesmo bloco. Uma rota sem escopo declara por quê: `x-kumi-open` no contrato para a `/v1`, e `kumi/routes.go` para as rotas do protocolo.

### Quem pode ter um escopo

O `kumi-auth` decide cada chamada da `/v1` pelo contrato, antes do comando (ADR 42). Os comandos cuidam do que depende de quem é afetado:

| Regra | Onde vale | Recusa |
|---|---|---|
| Um escopo só vai para um tipo que está em `callers` | ao conceder a uma pessoa, a um app ou a um profile, no cálculo do que alguém tem e em cada emissão de token | 403 `KAGI-0050` |
| Quem concede precisa ter o que concede. Um escopo que só aceita apps é concedido por quem tem todos os escopos do `tenant-admin` | pessoas, apps e profiles | 403 `KAGI-0011` |
| Mudar o meio de entrar de outra pessoa exige ter os escopos dela | senha, segundo fator, vínculo do SSO e acesso de emergência | 403 `KAGI-0011` |
| Trocar o segredo de um app exige ter os escopos dele | `POST /v1/apps/{app_id}/secret/rotate` | 403 `KAGI-0011` |
| Mudar como o tenant inteiro entra exige todos os escopos do `tenant-admin`, e é ato de uma pessoa | provedores de login, domínios, provedores de mensagem, política de MFA e de SSO | 403 `KAGI-0011` para uma pessoa, `KUMI-0004` para um app |

Com `KUMI_INSTALLATION=byoc` não existe outro tenant: as rotas dos escopos com `tenant: customers` respondem 404, e ninguém recebe esses escopos.

Na subida, o Kagi ajusta o que está guardado em profiles, pessoas e apps: troca o nome de um escopo renomeado pelo atual e tira o que não aceita quem o tem. Cada mudança vai para a trilha do tenant. Os nomes trocados até hoje:

| Antes | Agora |
|---|---|
| `kagi:tenants:write` | `kagi:tenants:apply` (só o Kanri) e `kagi:domains:release` (só um operador) |
| `kagi:tenants:onboard` | `kagi:tenants:invite` |
| `kagi:branding:read` | nenhum: qualquer pessoa ou app do tenant lê a marca |

### Quem chama

Todo token de acesso leva `kumi_caller` (ADR 42): `person`, `operator` (uma pessoa do tenant da plataforma), `app` ou `service:<nome>` (um serviço da Kumi). O Kagi calcula o valor num ponto só da emissão, depois dos atributos do app, e não assina um token de acesso sem ele.

Os serviços da Kumi têm um app cada no tenant da plataforma (`<tenant da plataforma>.<nome>`), que só a configuração cria e muda: a cada subida o Kagi compara os apps com `KAGI_SERVICES`, dá a cada um os escopos que o citam em `callers` e desativa o de um serviço que saiu da lista. Um serviço só prova quem é com a própria chave, e trocar o endereço das chaves revoga os tokens já emitidos para ele. `/v1/apps` não lista nem muda esses apps.

**Conexões.** Um serviço da Kumi só age no tenant de um cliente por uma conexão, que uma pessoa do tenant cria com `PUT /v1/connections/{serviço}` e apaga com `DELETE`, sempre com o segundo fator recente (`kagi:connections:write`). O token sai com o `tid` do cliente, `kumi_caller: service:<nome>` e só os escopos que os contratos dão à conexão. Não há segredo: a prova é a chave do serviço, no endereço que está em `KAGI_SERVICES`. A lista de IPs do tenant não vale para ela. Apagar vale na hora e derruba o token em uso. A cada subida o Kagi atualiza o endereço das chaves e desativa as conexões de um serviço que saiu da lista, mas nunca cria uma conexão nem dá a ela um escopo novo.

### O segundo operador

Dois atos de um operador só valem depois que **outro** operador confirma, em até 24 horas. Vencido o prazo, pede-se de novo.

| O que se pede | Enquanto ninguém confirma | Quem confirma |
|---|---|---|
| O convite do primeiro admin de um cliente (`POST /v1/tenants/{tenant_id}/invitations`) | o convite fica em `awaiting_confirmation`, e nenhum email sai | `POST .../invitations/{invitation_id}/confirm` |
| Acesso de operador a uma pessoa: todo escopo que só um operador tem | a pessoa guarda o profile ou o escopo, e ele não entra no token | `POST /v1/operators/requests/{request_id}/confirm` |

A regra do acesso de operador fica no cálculo dos escopos de cada pessoa, e não em cada rota: vale para o profile, o escopo avulso, um profile do tenant que mudou, uma pessoa reativada e a que teve o segundo fator redefinido. Quem pediu qualquer parte não confirma, nem a própria pessoa. Ela precisa antes ter entrado e cadastrado o segundo fator. `GET /v1/operators` mostra quem opera a instalação e o que está à espera.

**Os dois primeiros operadores vêm da configuração**, `KAGI_BOOTSTRAP_ADMIN_*` e `KAGI_BOOTSTRAP_SECOND_OPERATOR_*`, e já nascem confirmados. É também a saída quando não há quem confirme: um `username` novo na configuração cria outro operador na próxima subida. Um `username` que já existe não muda.

`KAGI_SECOND_OPERATOR=off` deixa quem pede confirmar sozinho, para uma instalação de uma pessoa só. O Kagi só aceita `off` com `DEPLOYMENT_ENV` definida como `local` ou `dev`, e sem ela não sobe, avisa no log a cada subida, responde `second_operator: off` em `GET /v1/operators` e marca na trilha o que foi confirmado assim (`confirmed_alone`). Quando a instalação volta a `required`, quem foi confirmado sozinho perde o acesso de operador até um segundo operador confirmar.

### O cliente que perdeu os admins

Um cliente volta a entrar pelo **contato de recuperação** que um admin dele registrou antes, em `PUT /v1/recovery/contact`. Sem contato, a plataforma não tem como dar acesso a ninguém, e não há exceção (ADR 42, seção 5).

1. O operador inicia a recuperação em `POST /v1/tenants/{tenant_id}/recovery`. Ele vê se existe contato, e nunca o endereço.
2. O Kagi avisa todos os admins por email e manda o link ao contato. Se nenhum aviso sai, o link também não sai.
3. O link só funciona 72 horas depois, uma vez, até `KAGI_INVITATION_TTL`. Nesse tempo qualquer admin cancela em `POST /v1/recovery/cancel`.
4. Quem aceita vira o admin, com senha nova, e cadastra um segundo fator novo ao entrar. O acesso dos admins anteriores é desligado, com aviso por email, e só o novo admin o religa. O contato usado sai, e o console pede outro.

Trocar ou remover o contato avisa o contato anterior e os admins, e encerra a recuperação em andamento. Suspender ou fechar o tenant também a encerra, e o fechamento apaga o contato. Onde o tenant exige SSO, a pessoa recuperada entra por senha, como acesso de emergência. `needs_setup` em `GET /v1/recovery` diz que o tenant tem um admin só e nenhum contato.

**No BYOC e no tenant da plataforma** essas rotas não valem: quem opera a instalação põe um `KAGI_BOOTSTRAP_ADMIN_USERNAME` novo, com `EMAIL` e `PASSWORD`, e reinicia o Kagi. A pessoa nasce com os dois profiles e cadastra o segundo fator ao entrar.

### O segredo de um app

| Rota | O que faz |
|---|---|
| `POST /v1/apps/{app_id}/secret/rotate` | cria um segredo novo e o devolve uma única vez. O atual segue valendo por `overlap_seconds`: 1 dia sem o campo, 7 dias no máximo, `0` o encerra na hora |
| `DELETE /v1/apps/{app_id}/secret/previous` | encerra o segredo anterior antes do prazo |

Os dois segredos só coexistem durante esse prazo: uma nova troca encerra na hora o que ainda sobrava da anterior. `previous_secret_expires_at` diz, em `GET /v1/apps/{app_id}`, até quando o anterior vale.

Um segredo encerrado na hora leva junto os tokens do app, porque um token não diz com qual segredo saiu. O app pede outro com o segredo atual. No fim normal do prazo nada é revogado: o último token do segredo anterior vence em até 5 minutos. A trilha registra `app.secret_rotated` e `app.previous_secret_ended`.

### Segundo fator nas chamadas

O token de uma pessoa diz como (`amr`) e quando (`auth_time`) ela provou o segundo fator. O refresh copia os dois do login e nunca renova o `auth_time` (ADR 40).

| Marca do escopo | Pessoa | App | Tenant com MFA opcional |
|---|---|---|---|
| `step_up` | `amr` com `mfa` | passa | dispensa a pessoa |
| `fresh_mfa` | `amr` com `mfa` e `auth_time` dos últimos 10 minutos | recusado | não dispensa |

Quem não prova o segundo fator recebe 401 com `insufficient_user_authentication`. No Kagi, `fresh_mfa` vale para `kagi:idps:write`, `kagi:messaging:write`, `kagi:users:mfa`, `kagi:tenants:invite`, `kagi:tenants:recover`, `kagi:operators:confirm`, `kagi:recovery:write` e `kagi:domains:release`. Desligar a MFA do tenant responde 403 `KAGI-0012` quando o segundo fator da pessoa já não conta.

Quando um serviço pede um segundo fator recente (`insufficient_user_authentication` com `max_age`), o console abre um login novo com `"step_up": true` em `POST /v1/sign-in/password` ou `POST /v1/sign-in/sso/start`. Esse login sempre pede o TOTP do Kagi, ou o cadastra, também com a MFA opcional e pelo SSO do tenant.

## Eventos

| Tópico | Conteúdo |
|---|---|
| `kagi.audit.v1` | fatos `kagi.audit.recorded.v1` para a trilha do Kiroku. Quando um token do tenant da plataforma age em outro tenant, o fato leva `operator` e o cabeçalho `kumi_operator` |
| `kagi.actor.v1` | nome de exibição de cada pessoa e app (`kagi.actor.labeled.v1`) e o pedido para esquecê-lo (`kagi.actor.forgotten.v1`), que o Kiroku mostra na trilha (ADR 27). Tópico compactado, com o contrato no `actorfact` da `kumi-events` |
| `kagi.access.v1` | revogações de acesso, lidas pelos outros serviços via `kumi-auth` |
| `kagi.key.v1` | rotação das chaves de assinatura, lida pelos outros serviços via `kumi-auth` |

O relay do outbox e a rotação das chaves rodam no mesmo processo, conforme `KAGI_WORKERS`.

O Kagi também lê as revogações que publica (`kumi-auth/guard`), e o `/readyz` só responde 200 depois da primeira leitura. Os três tópicos precisam existir antes dele: quem os cria é a instalação, e não o Kagi. Um tópico vazio basta, então a primeira subida não espera nenhum login nem token. Depois de pronto, o Kagi segue atendendo sem o Kafka.

## Rodar

O Kagi precisa de Postgres com o banco `kagi`, o role `kagi_engine` e o schema `casdoor` criados antes da primeira subida. O passo a passo está em [kagi/migrations/README.md](kagi/migrations/README.md).

1. Ajuste `dataSourceName` em `conf/app.conf`, ou passe-o como variável de ambiente. Toda chave de `conf/app.conf` aceita uma variável de ambiente com o mesmo nome.
2. Defina as variáveis obrigatórias da seção de configuração.
3. Crie os tópicos da seção [Eventos](#eventos).
4. Suba o processo com a tag `kumi`:

```sh
go run -tags kumi .
```

Em um banco vazio, o Kagi cria a chave de assinatura antes de abrir a porta HTTP.

Sem a tag `kumi` o build falha de propósito (`kumi_build_tag.go`). Os alvos herdados `make run`, `make backend` e `make ut` não passam a tag.

A imagem de produção sai do `Dockerfile`.

## Testar

| Comando | O que roda | Precisa de Docker |
|---|---|---|
| `make check` | build e `go vet` com `-tags kumi`, os testes de integração incluídos | não |
| `make test` | os testes de unidade de todos os pacotes, menos o e2e | não |
| `make lint` | `golangci-lint` (só gofumpt) | não |
| `make contracts-check` | o catálogo de escopos contra os contratos dos outros serviços | não |
| `make test-integration` | os adaptadores de Postgres em Testcontainers e a porta de chaves no Vault com `KEYS_PROVIDER=vault` | sim |
| `make e2e` | o fork inteiro sobre Postgres e Kafka em Testcontainers. Um caso compila o Mamori de `KAGI_E2E_MAMORI_DIR` (padrão `../mamori`) e outro o Kiroku de `KAGI_E2E_KIROKU_DIR` (padrão `../kiroku`); cada um é pulado sem o seu | sim |

Para regravar o contrato e a matriz de acesso depois de mudar uma rota ou um escopo:

```sh
go test -tags kumi ./kagi/identity/httpapi -run TestCommitted -update
```

O CI (`.github/workflows/ci.yml`) roda `make check lint test contracts-check` em todo pull request e merge para `develop`. Ele clona a `libs` e os outros serviços ao lado do Kagi. O workflow `integration.yml` roda `make test-integration e2e` e só sobe à mão (`workflow_dispatch`).

Antes de todo push na `develop` que mude mais que Markdown, rode `make pre-push` com o Docker de pé, já com o `git pull --rebase` feito. Se a `develop` andar durante a rodada, faça o rebase e repita só quando os commits novos mexerem no código que a sua mudança usa ou altera. Ele roda o mesmo que o CI e mais as suítes que precisam de Docker (`make test-integration e2e`). Essas o CI não roda, para poupar os minutos do Actions: o `integration.yml` só sobe à mão (`workflow_dispatch`). O `pre-push` também falha quando o código alcança uma vulnerabilidade publicada (`make vuln`, com o govulncheck) ou quando um commit novo traz um segredo (`make secrets`, com o gitleaks).

O `make contract-gate`, que o `pre-push` roda, compara o contrato com o da `develop` remota e recusa a quebra sem motivo. O motivo vai no fim da mensagem do commit que quebra: `Api-Breaking: <motivo>`.

## Configuração

O motor lê `conf/app.conf`. A parte da Kumi lê variáveis de ambiente (`kagi/platform/bootstrap/config.go`), e o processo não sobe sem as obrigatórias.

| Variável | Padrão | Uso |
|---|---|---|
| `DATABASE_URL` | obrigatória | role da aplicação no banco `kagi` (sem `BYPASSRLS`) |
| `DATABASE_MIGRATION_URL`, `DATABASE_APP_ROLE`, `DATABASE_SCHEMA` | | role das migrações, nome do role da aplicação, prefixo do schema da Kumi |
| `DATABASE_CREATE_IF_MISSING` | `false` | cria o banco na subida quando falta, para o banco local de desenvolvimento |
| `KUMI_DB_PASSWORD_DIR` | | pasta com um arquivo por usuário do banco, com a senha; usada quando a URL ou o `dataSourceName` não traz senha |
| `KUMI_INSTALLATION` | obrigatória | `saas` (a instalação que a Kumi opera) ou `byoc` (a de um cliente). Com `byoc`, as rotas sobre outros tenants não existem, e um Kanri configurado para a subida |
| `TENANCY_TENANT_ID` | | o tenant da plataforma |
| `AUTH_ISSUER` | obrigatória | emissor dos tokens que chamam a `/v1` |
| `AUTH_AUDIENCE`, `AUTH_LEEWAY` | `kagi`, `30s` | audiência e folga na verificação desses tokens |
| `AUTH_DPOP_ORIGINS`, `AUTH_DPOP_WINDOW` | —, `60s` | origens em que a `/v1` é chamada, separadas por vírgula: a pública e a interna que o Mado usa. Sem ela, vale o `Host` da requisição |
| `AUTH_TRUSTED_PROXIES` | — | CIDRs ou endereços dos proxies na frente do Kagi. O IP de quem chama a `/v1` só sai do `X-Forwarded-For` atrás deles; o do login no console vem na asserção do Mado |
| `AUTH_REVOCATION_BROKERS`, `AUTH_REVOCATION_TOPIC`, `AUTH_REVOCATION_LOOKBACK` | `KAFKA_BROKERS`, `kagi.access.v1`, `20m` | tópico das revogações e janela relida na subida |
| `KAFKA_BROKERS` | obrigatória | brokers dos tópicos (o Kagi publica pelo outbox) |
| `KAGI_SERVICES` | | os serviços da Kumi que chamam o Kagi com a própria chave (`private_key_jwt`), como `nome=endereço do JWKS`, separados por vírgula: `kanri=https://kanri.example.com/.well-known/jwks.json`. O endereço segue a regra do `KAGI_CONSOLE_JWKS_URI`. Um nome que o Kagi não conhece para a subida. O `kura` só tem conexões, sem app no tenant da plataforma. O Kanri é o único que chama `PUT /v1/tenants/{tenant_id}`: uma instalação sem ele (BYOC) não o põe na lista, e a rota não existe |
| `KAGI_WORKERS` | `relay,rotation` | laços que o processo roda |
| `KEYS_PROVIDER`, `KEYS_SIGNING_RING`, `KEYS_*` | `KEYS_PROVIDER` e `KEYS_SIGNING_RING` obrigatórias | provedor das chaves de assinatura (`kumi-keys`: local, Vault ou KMS) |
| `KAGI_KEYS_*` | | ativação, rotação e retirada das chaves |
| `KAGI_CONSOLE_URL`, `KAGI_CONSOLE_REDIRECT_URIS`, `KAGI_CONSOLE_JWKS_URI` | | o console que confia no Kagi. O endereço das chaves é `https`; `http` só para um Service do mesmo cluster (`<serviço>.<namespace>.svc` ou `.svc.cluster.local`), ou quando o `AUTH_ISSUER` também é `http` |
| `KAGI_SIGN_IN_*` | | validade do fluxo e do código, limites por IP, email e cliente |
| `KAGI_PASSWORD_RESET_*` | `KAGI_PASSWORD_RESET_EMAIL=off` | envio dos emails do console, a recuperação de senha e o convite: `off`, `env` (o servidor SMTP destas variáveis) ou `platform` (o provedor do tenant da plataforma). Com `KUMI_INSTALLATION=saas`, `platform` para a subida |
| `KAGI_INVITATION_TTL` | `72h` | validade do link do convite, de `1h` a `168h` |
| `KAGI_TEMPORARY_PASSWORD_TTL` | `72h` | validade da senha temporária que o admin de um tenant dá às pessoas dele |
| `KAGI_BOOTSTRAP_ADMIN_*` | | o primeiro operador da instalação: `USERNAME`, `EMAIL` e `PASSWORD` |
| `KAGI_BOOTSTRAP_SECOND_OPERATOR_*` | | o segundo operador, com os mesmos três valores. Não pode repetir nenhum deles |
| `KAGI_SECOND_OPERATOR` | `required` | `off` dispensa o [segundo operador](#o-segundo-operador). Só com `DEPLOYMENT_ENV` definida como `local` ou `dev`; sem ela, não sobe |
| `KAGI_BRANDING_BUCKET` | | bucket do logo do tenant (`kumi-storage`) |
| `KAGI_API_DOCS` | `protected` | página `/v1/docs` |

## ADRs

- [06: O Kagi é o fork do Casdoor](https://github.com/kumi-blocks/architecture/blob/develop/adr/06-kagi-e-o-fork.md)
- [14: A `/v1` completa e um binário enxuto](https://github.com/kumi-blocks/architecture/blob/develop/adr/14-kagi-v1-completa-e-binario-enxuto.md)
- [16: Rotação, audiência por recurso, DPoP e MFA nos escopos de dinheiro](https://github.com/kumi-blocks/architecture/blob/develop/adr/16-seguranca-do-token-rotacao-audiencia-dpop-mfa.md)
- [26: Profiles do tenant e profiles da plataforma](https://github.com/kumi-blocks/architecture/blob/develop/adr/26-profiles-do-tenant-e-profiles-da-plataforma.md)
- [27: Quem é a pessoa, no token e na trilha](https://github.com/kumi-blocks/architecture/blob/develop/adr/27-quem-e-a-pessoa-no-token-e-na-trilha.md)
- [29: Onboarding das pessoas de um cliente](https://github.com/kumi-blocks/architecture/blob/develop/adr/29-onboarding-das-pessoas-de-um-cliente.md)
- [30: Login no console pela API do Kagi](https://github.com/kumi-blocks/architecture/blob/develop/adr/30-login-no-console-pela-api-do-kagi.md)
- [31: O Kagi construído sobre o Casdoor](https://github.com/kumi-blocks/architecture/blob/develop/adr/31-kagi-construido-sobre-o-casdoor.md)
- [32: Escopos, profiles e áreas do console](https://github.com/kumi-blocks/architecture/blob/develop/adr/32-escopos-perfis-e-areas-do-console.md)
- [33: `kumi-storage`, object storage unificado](https://github.com/kumi-blocks/architecture/blob/develop/adr/33-kumi-storage-object-storage-unificado.md)
- [34: Login no console pelo SSO do tenant](https://github.com/kumi-blocks/architecture/blob/develop/adr/34-login-no-console-pelo-sso-do-tenant.md)
- [40: MFA recente em contrato, planos e licenças](https://github.com/kumi-blocks/architecture/blob/develop/adr/40-mfa-recente-imposta-pela-api.md)
- [41: Nagare e Kiroku são extensões que o cliente liga e desliga](https://github.com/kumi-blocks/architecture/blob/develop/adr/41-nagare-e-kiroku-sao-extensoes.md)
- [42: Um padrão único de acesso](https://github.com/kumi-blocks/architecture/blob/develop/adr/42-padrao-unico-de-acesso.md)
