# Operations guide

All commands run with Docker only. Node.js does not have to be installed on the VPS or on your computer.



## 0. Overview

Signing needs the private key, and the key lives only on the VPS. Git runs on your own computer. A new record therefore takes two places:

| Where | What |
|---|---|
| Your computer | Create the record file and the DID document. Commit and push at the end. |
| VPS | Calculate hashes, sign, verify. The key never leaves this machine. |

The files travel between the two places by copy and paste (`cat` on the VPS, paste into the local file).

Quick path for a new record:

1. Create the IDs and the timestamp (section 1).
2. Write the record file and the DID document on the VPS (section 3, steps 2 and 4).
3. `hash.js`, then `sign.js`, then `didoc.js`, then `verify.js` (steps 3, 6, 7, 8).
4. Copy both files into the local repository, commit, push (step 9).
5. Check the live result (step 10).

Always sign before you push. Then the repository never contains an invalid or unsigned record, and the deployment on `main` never publishes one.



## 1. Preparation (once per machine)

### VPS

Work in a clone of the repository, not in `/opt/recordweb-org` (the deployment resets that directory with `git reset --hard`).

```bash
git clone [https://github.com/recordweb/recordweb-org.git](https://github.com/recordweb/recordweb-org.git) ~/work/recordweb-org
cd ~/work/recordweb-org
```

Define the helper `rwnode`. It is only a shell function that starts a temporary Node container for each call, mounts the current directory at `/work` and the key directory read-only at `/keys`. There is no permanent container. Add it to `~/.bashrc` once:

```bash
cat >> ~/.bashrc <<'EOF'

rwnode() {
  docker run --rm --user "$(id -u):$(id -g)" \
    -v "$PWD":/work -v "$HOME/rwta-keys":/keys:ro -w /work \
    node:24-alpine node "$@"
}
EOF
source ~/.bashrc
type rwnode
```

Check: `type rwnode` prints the function. If it says `not found`, the function is missing, and `source ~/.bashrc` was not run in this session.

`rwnode` must be called from the repository root, because it mounts the current directory.

Before every session, reset the clone:

```bash
cd ~/work/recordweb-org
git fetch --all
git reset --hard origin/main
git clean -fd
```

If you cannot use Git on the VPS (no user or token for GitHub), copy the files by hand instead (see step 8).

### Values you need for each record

Create a new UUIDv4 (for namespace or record IDs):

```bash
docker run --rm alpine cat /proc/sys/kernel/random/uuid
```

Create a UTC timestamp:

```bash
date -u +%Y-%m-%dT%H:%M:%SZ
```

The timestamp is used for `createdAt`, `modifiedAt` and in the DID document. Once the hashes are calculated, do not change it. Any change alters all hashes and the signature.



## 2. The private key

The RWTA signs every record with one Ed25519 key pair.

**Where the key lives.** In `~/rwta-keys/rwta-ed25519-private.pem` on the VPS, directory mode `700`, file mode `600`. Check with `ls -l ~/rwta-keys`. It must never be inside a Git working copy, never be committed and never be copied to your computer or to the server that runs the resolver. The resolver does not need it. The `.gitignore` of the repository excludes `*.pem` as a safety net.

**Backup.** Keep an offline copy (for example in the password manager). If the key is lost, nothing can be signed any more. If it leaks, anyone can sign in the name of the RWTA. The key in the DID document cannot be replaced according to the current RWP draft, so there is no rotation.

**Create it (once).** Create the directory first. Otherwise Docker creates it with root ownership.

```bash
mkdir -p ~/rwta-keys && chmod 700 ~/rwta-keys
cd ~/work/recordweb-org
docker run --rm --user "$(id -u):$(id -g)" \
  -v "$PWD/tools":/tools -v "$HOME/rwta-keys":/keys \
  node:24-alpine node /tools/keygen.js /keys
```

The script refuses to overwrite an existing key. It prints the `publicKeyMultibase` (starts with `z6Mk`). The public key of the RWTA is currently:

```
z6MkpgYzzH9AJJTnsYYMEaaVPZN2t2iCsz76ShftvkBt5jpP
```

It is entered as `publicKeyMultibase` in every DID document in `data/did/`. After signing, the output of `sign.js` shows the same value. If it differs, you used the wrong key. Stop and do not push.
It is entered as `publicKeyMultibase` in the DID document of the AgentRecord of the RWTA (`data/did/agent-recordweb-trust-association.json`). DID documents of other Records do not contain a verification method. After signing, the output of `sign.js` and `didoc.js` shows the same value. If it differs, you used the wrong key. Stop and do not push.



## 3. Add a new record

Example: a new Record of an existing Record type. Replace the placeholders in angle brackets.

1. **Choose the type.** Take the DID of the SchemaRecord that defines the type (for instance the Agent SchemaRecord `c25a00eb-552e-4696-bed7-69a0839ad460` or the Sample SchemaRecord `bf9087ea-10c4-4ea3-94b7-1828f37007f8`). Its record file must be in the same folder `data/records/d2d14675-50c9-463d-b564-1ea50644c836/`, because `hash.js` reads it from there.

2. **Create the ID** (section 1) and the file `data/records/d2d14675-50c9-463d-b564-1ea50644c836/<record-id>.json`. Leave the hash fields empty:

```json
{
  "did": "did:rec:d2d14675-50c9-463d-b564-1ea50644c836:<record-id>",
  "metadata": {
    "core": {
      "recordType": "did:rec:d2d14675-50c9-463d-b564-1ea50644c836:<schema-record-id>",
      "schemaVersion": "",
      "transit": "internal"
    },
    "governance": {
      "owner": "did:rec:d2d14675-50c9-463d-b564-1ea50644c836:efd09e7b-5f65-4637-b06c-404a9da97f0b",
      "classification": "public"
    },
    "extensions": []
  },
  "payload": [
    {
      "versionHash": "",
      "state": "finalized",
      "parents": [],
      "createdAt": "<timestamp>",
      "modifiedAt": "<same timestamp>",
      "proof": [],
      "representations": [
        {
          "format": "application/json",
          "content": { },
          "contentHash": "",
          "primary": true,
          "role": "source"
        }
      ]
    }
  ],
  "recordHash": ""
}
```

Put the payload in `content`. It has to conform to the `jsonSchema` of the SchemaRecord. The verification does not check this yet, so validate it yourself. Optional fields that you do not use are left out, never set to `null` or an empty string.

3. **Calculate the hashes.** This fills `contentHash`, `versionHash`, `schemaVersion` (taken from the SchemaRecord file) and `recordHash`:

```bash
rwnode tools/hash.js data/records/d2d14675-50c9-463d-b564-1ea50644c836/<record-id>.json
```

Note the printed `versionHash`. You need it in the next step. If a line says `WARNING: SchemaRecord of recordType not found`, the SchemaRecord file is not in the same folder.

4. **Create the DID document** `data/did/<record-id>.json`. `currentVersionHash` is the `versionHash` printed in step 3, `created` and `updated` are the `createdAt` of the Version. The `proof` is added in step 6a:

```json
{
  "@context": [
    "https://www.w3.org/ns/did/v1",
    "https://w3id.org/security/data-integrity/v2",
    "https://w3id.org/recordweb/contexts/v1"
  ],
  "id": "did:rec:d2d14675-50c9-463d-b564-1ea50644c836:<record-id>",
  "recordEndpoint": [
    "https://recordweb.org/resolver/records/d2d14675-50c9-463d-b564-1ea50644c836/<record-id>"
  ],
  "created": "<createdAt>",
  "updated": "<createdAt>",
  "currentVersionHash": "sha256:<versionHash>",
  "controller": "did:rec:d2d14675-50c9-463d-b564-1ea50644c836:agent-recordweb-trust-association"
}
```

The `@context` array is fixed: DID v1, Data Integrity, RWP context, in this order. A DID document that contains a Multikey (only the DID document of an AgentRecord) additionally carries `https://w3id.org/security/multikey/v1` as second entry. The DID document of a Record that is not an AgentRecord contains no `verificationMethod`. Keys are published in the DID document of the AgentRecord only.

Only `id` and `created` must never change. `controller` is the AgentRecord that signs the DID document.

5. **Check without signature (optional).**

```bash
rwnode tools/verify.js data
```

A missing proof is only a warning (`finalized without proof`). Errors at this point mean wrong or empty hashes, a wrong `currentVersionHash` or a wrong file name (see section 6).

6. **Sign.** Needs the private key in `~/rwta-keys`. The last argument is the key in the DID document of the AgentRecord:

```bash
rwnode tools/sign.js data/records/d2d14675-50c9-463d-b564-1ea50644c836/<record-id>.json \
  /keys/rwta-ed25519-private.pem \
  "did:rec:d2d14675-50c9-463d-b564-1ea50644c836:agent-recordweb-trust-association#key-1"
```

Copy the command as it is, with the line breaks (`\`) at the end of the first two lines and a space before them. The output shows three lines: `publicKeyMultibase`, `proofValue` and `recordHash`. The `publicKeyMultibase` must be the RWTA key from section 2.

`sign.js` stops if `contentHash` or `versionHash` does not match the content. It writes the `proof` into the file and recalculates `recordHash`. The signature is deterministic: running it again gives the same result.


7. **Sign the DID document.** Same key as in step 6. The last argument is the Record file. `didoc.js` takes `currentVersionHash` from its last Version, so you do not have to enter it by hand. The proof has the purpose `capabilityInvocation`:

```bash
rwnode tools/didoc.js data/did/<record-id>.json \
  /keys/rwta-ed25519-private.pem \
  "did:rec:d2d14675-50c9-463d-b564-1ea50644c836:agent-recordweb-trust-association#key-1" \
  data/records/d2d14675-50c9-463d-b564-1ea50644c836/<record-id>.json
```

The output shows `publicKeyMultibase`, `proofValue`, `currentVersionHash` and `versionHash (DID doc)`. The `publicKeyMultibase` must be the RWTA key from section 2. The `versionHash (DID doc)` includes the proof. Note it: the next version of this DID document refers to it as `previousVersionHash`.

`didoc.js` stops if the key does not match the verification method. Run it again after every change of the DID document. The signature is deterministic.

8. **Verify everything:**

```bash
rwnode tools/verify.js data
for f in data/did/*.json; do echo "$f"; rwnode tools/didoc.js --verify "$f" || break; done
```

Expect `proof valid` for every DID document.

9. **Publish.**

If you can use Git on the VPS:

```bash
git add data
git commit -m "Add record <record-id>"
git push origin main
```

If not, copy the two files to your local clone of the repository: show each file on the VPS with `cat <file>`, create the file with the same path locally and paste the content. Do not retype values. Then commit and push locally. As the only maintainer you may push to `main`. With more people, use a branch and a pull request: the workflow runs the verification on the pull request, and after the merge to `main` it deploys.

The workflow verifies the repository before it deploys. The result must also be `0 errors`.

10. **Check the live result:**

```bash
curl -s [https://recordweb.org/resolver/did/did:rec:d2d14675-50c9-463d-b564-1ea50644c836](https://recordweb.org/resolver/did/did:rec:d2d14675-50c9-463d-b564-1ea50644c836):<record-id>
curl -s [https://recordweb.org/resolver/records/d2d14675-50c9-463d-b564-1ea50644c836/](https://recordweb.org/resolver/records/d2d14675-50c9-463d-b564-1ea50644c836/)<record-id> | grep -E '"recordHash"|"proofValue"'
```

The `recordHash` must equal the value printed in step 6. Wait until the workflow has finished. The RecordFinder resolves the record when the GNR entry exists.

**Rules**

- Always in this order: write the file, `hash.js`, `sign.js`, `didoc.js`, `verify.js`, then push.
- Never edit a record after signing. After any change, run `hash.js` and `sign.js` again (in this order).
- Never edit a DID document after signing. After any change, run `didoc.js` again.
- Never edit a finalized Version. A correction is a new Version of the same record (see section 4).
- File names are `<uuid>.json` in lower case. A double extension `.json.json` does not resolve.
- Never copy the private key off the VPS.



## 4. New version of an existing record

This has not yet been exercised in this repository. The procedure follows the RWP draft:

1. Add a new object to the `payload` array of the record. `parents` contains the `versionHash` of the superseded Version. `createdAt` and `modifiedAt` are new.
2. Run `hash.js` and `sign.js` on the file. Both work on the last Version in `payload`.
3. In the DID document set a new `updated` and `previousVersionHash` (the `versionHash (DID doc)` printed by `didoc.js` for the previous DID document version). Then run `didoc.js` again; it takes `currentVersionHash` from the record. The resolver serves only the latest DID document. The history of the DID document is kept in Git until the resolver stores it.
4. Run `verify.js`, push, check the live result.

If the record is a SchemaRecord, the new Version must contain `previousSchemaVersion`. Records of the type have to refer to the new schema version in their own `schemaVersion` when they are updated.



## 5. Infrastructure reference

The infrastructure is not part of this repository. This section records how it is set up.

**Docker.** `docker-compose.yml` publishes no port. The container `recordweb-org` joins the external Docker network that `poc-nginx` is in (the network name is set in the compose file). `data/` is mounted read-only at `/app/data`.

**nginx.** In the configuration of `poc-nginx` (`default.conf`):

```nginx
server {
    listen 80;
    server_name recordweb.org www.recordweb.org;

    location / {
        proxy_pass http://recordweb-org:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

After a change: `docker exec poc-nginx nginx -t` and `docker exec poc-nginx nginx -s reload`.

**Port of poc-nginx.** `poc-nginx` publishes `127.0.0.1:8081:80` in its own compose file. Port 80 of the VPS belongs to another nginx container (`tws-nginx`).

**Cloudflare.** The domain `recordweb.org` is a zone in the Cloudflare account. The tunnel `poc-vps` has a published application route `recordweb.org` -> `http://localhost:8081`. Cloudflare terminates TLS; no certificate is needed on the VPS. `cloudflared` runs directly on the VPS.

**GNR.** The namespace `d2d14675-50c9-463d-b564-1ea50644c836` is registered with the resolver endpoint `https://recordweb.org/resolver/did` (no trailing slash).

**GitHub Actions.** Secrets `VPS_HOST`, `VPS_USER` and `VPS_SSH_KEY` are set in the repository. The repository has to be public, because the VPS clones it over HTTPS.



## 6. Troubleshooting

| Symptom | Likely cause and check |
|---|---|
| `rwnode: command not found` | The function is not defined in this session. Add it to `~/.bashrc` (section 1) and run `source ~/.bashrc` |
| `verify.js`: `contentHash missing or without sha256: prefix` | Hash fields are still empty. Run `hash.js` |
| `verify.js`: `recordHash is ..., calculated ...` | The file changed after the last `hash.js` or `sign.js`. Run both again |
| `verify.js`: `currentVersionHash differs from versionHash ...` | The DID document does not carry the current `versionHash`. Update `currentVersionHash` |
| `verify.js`: `finalized without proof` | Only a warning. The record is not signed yet |
| Record returns `404`, DID document works | File is not at `data/records/<namespace>/<record-id>.json`, or the name has a double `.json`. Run `find data -type f` in `/opt/recordweb-org` and `docker compose exec -T recordweb-org ls -R /app/data` |
| `curl` to `127.0.0.1:80` returns `Empty reply from server` | Port 80 belongs to `tws-nginx`. Use `127.0.0.1:8081` with `-H "Host: recordweb.org"` |
| `nginx -t` reports `host not found in upstream` | The container `recordweb-org` is not running or not in the network of `poc-nginx` |
| `verify.js`: `versionHash is ..., calculated ...` | Content changed after hashing. Run `hash.js` and `sign.js` again |
| `verify.js`: `signature is invalid` | Record changed after signing, or the DID document of the signer holds a different or placeholder key |
| `verify.js`: `schemaVersion differs` | `hash.js` ran without the SchemaRecord file next to it, or the SchemaRecord got a new Version |
| `sign.js`: `versionHash does not match` / `contentHash does not match` | Run `hash.js` first |
| `Permission denied` in a tool run | Missing `--user "$(id -u):$(id -g)"`, or the key directory was created by Docker as root. Remove it and create it with `mkdir` first |
| Workflow warning about Node 20 | Use `actions/checkout@v7`, `actions/setup-node@v7` and `node-version: 24` |
| `didoc.js`: `the private key does not match publicKeyMultibase` | Wrong key in `~/rwta-keys`, or the DID document of the AgentRecord holds a different key. Do not push |
| `didoc.js --verify`: `signature is invalid` | The DID document changed after signing, or `@context` differs. Run `didoc.js` again |