/* SPDX-License-Identifier: MIT */
#include "store_fixtures.h"

#include <errno.h>
#include <fcntl.h>
#include <jansson.h>
#include <libgen.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>

#include "cred_store.h"
#include "harness.h"
#include "xalloc.h"
#include "providers/codex_accounts.h"
#include "transport/ca.h"

static char *base64url_encode(const unsigned char *data, size_t len)
{
    static const char table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t out_len = ((len + 2) / 3) * 4;
    char *out = xmalloc(out_len + 1);
    size_t i = 0, j = 0;
    while (i + 3 <= len) {
        unsigned int v = (data[i] << 16) | (data[i + 1] << 8) | data[i + 2];
        out[j++] = table[(v >> 18) & 63];
        out[j++] = table[(v >> 12) & 63];
        out[j++] = table[(v >> 6) & 63];
        out[j++] = table[v & 63];
        i += 3;
    }
    if (i < len) {
        unsigned int v = data[i] << 16;
        if (i + 1 < len)
            v |= data[i + 1] << 8;
        out[j++] = table[(v >> 18) & 63];
        out[j++] = table[(v >> 12) & 63];
        if (i + 1 < len)
            out[j++] = table[(v >> 6) & 63];
    }
    out[j] = '\0';
    return out;
}

static char *make_jwt(const char *email, const char *account_id)
{
    const char *header_json = "{\"alg\":\"none\",\"typ\":\"JWT\"}";
    char *payload_json = xasprintf(
        "{\"email\":\"%s\",\"https://api.openai.com/auth\":{\"chatgpt_account_id\":\"%s\"}}", email,
        account_id);
    char *h = base64url_encode((const unsigned char *)header_json, strlen(header_json));
    char *p = base64url_encode((const unsigned char *)payload_json, strlen(payload_json));
    char *jwt = xasprintf("%s.%s.", h, p);
    free(h);
    free(p);
    free(payload_json);
    return jwt;
}

static char *parent_dir_of(const char *path)
{
    char *copy = xstrdup(path);
    char *parent = dirname(copy);
    char *result = xstrdup(parent && *parent ? parent : ".");
    free(copy);
    return result;
}

static int cmp_str_ptr(const void *a, const void *b)
{
    const char *sa = *(const char *const *)a;
    const char *sb = *(const char *const *)b;
    return strcmp(sa, sb);
}

static int g_fault_mode; /* 0 none, 1 chmod, 2 lockdir */
static char *g_fault_parent;

int store_fixtures_seed_codex_pool(size_t count)
{
    json_t *accounts = json_array();
    char *first_key = NULL;
    for (size_t i = 0; i < count; i++) {
        char *email = xasprintf("user%zu@example.test", i);
        char *account_id = xasprintf("acct_%zu", i);
        char *id_token = make_jwt(email, account_id);
        json_t *account = json_object();
        json_object_set_new(account, "account_id", json_string(account_id));
        json_object_set_new(account, "access_token", json_string("access-token-synthetic"));
        json_object_set_new(account, "refresh_token", json_string("refresh-token-synthetic"));
        json_object_set_new(account, "id_token", json_string(id_token));
        json_array_append_new(accounts, account);

        char *key = codex_account_pool_key(email, account_id);
        if (i == 0)
            first_key = key;
        else
            free(key);
        free(email);
        free(account_id);
        free(id_token);
    }

    json_t *entry = json_object();
    json_object_set_new(entry, "accounts", accounts);
    if (first_key)
        json_object_set_new(entry, "active_account_id", json_string(first_key));
    int result = cred_store_set("codex", entry);
    json_decref(entry);
    free(first_key);
    return result;
}

int store_fixtures_seed_entry(const char *provider_id, json_t *entry)
{
    return cred_store_set(provider_id, entry);
}

int store_fixtures_read_codex_pool_keys(char ***keys_out, size_t *count_out)
{
    if (!keys_out || !count_out)
        return -1;
    *keys_out = NULL;
    *count_out = 0;

    json_t *entry = cred_store_get("codex");
    if (!entry)
        return -1;

    struct codex_account_pool pool;
    memset(&pool, 0, sizeof(pool));
    if (codex_account_pool_from_entry(entry, &pool) != 0) {
        json_decref(entry);
        return -1;
    }

    size_t n = pool.count;
    char **keys = calloc(n ? n : 1, sizeof(char *));
    if (!keys && n) {
        codex_account_pool_free(&pool);
        json_decref(entry);
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        keys[i] = codex_account_cred_pool_key(&pool.accounts[i]);
    }

    qsort(keys, n, sizeof(char *), cmp_str_ptr);

    codex_account_pool_free(&pool);
    json_decref(entry);

    *keys_out = keys;
    *count_out = n;
    return 0;
}

void store_fixtures_free_keys(char **keys, size_t count)
{
    if (!keys)
        return;
    for (size_t i = 0; i < count; i++)
        free(keys[i]);
    free(keys);
}

json_t *store_fixtures_codex_pool_snapshot(void)
{
    json_t *entry = cred_store_get("codex");
    if (!entry)
        return NULL;
    json_t *accounts = json_object_get(entry, "accounts");
    json_t *copy = accounts ? json_deep_copy(accounts) : NULL;
    json_decref(entry);
    return copy;
}

int store_fixtures_codex_pool_equal(json_t *a, json_t *b)
{
    if (a == b)
        return 1;
    if (!a || !b)
        return 0;
    char *sa = json_dumps(a, JSON_SORT_KEYS);
    char *sb = json_dumps(b, JSON_SORT_KEYS);
    int eq = sa && sb && strcmp(sa, sb) == 0;
    free(sa);
    free(sb);
    return eq;
}

int store_fixtures_codex_siblings_unchanged(json_t *before, json_t *after,
                                            const char *const *excluded_keys, size_t excluded_count)
{
    if (!before || !after)
        return 0;
    if (!json_is_array(before) || !json_is_array(after))
        return 0;
    if (json_array_size(before) != json_array_size(after))
        return 0;

    size_t n = json_array_size(before);
    for (size_t i = 0; i < n; i++) {
        json_t *bacc = json_array_get(before, i);
        char *bkey = codex_accounts_object_pool_key(bacc);
        int excluded = 0;
        if (bkey) {
            for (size_t k = 0; k < excluded_count; k++) {
                if (excluded_keys && excluded_keys[k] && strcmp(bkey, excluded_keys[k]) == 0) {
                    excluded = 1;
                    break;
                }
            }
        }
        if (excluded) {
            free(bkey);
            continue;
        }

        /* Find matching account in after. */
        json_t *match = NULL;
        for (size_t j = 0; j < json_array_size(after); j++) {
            json_t *aacc = json_array_get(after, j);
            char *akey = codex_accounts_object_pool_key(aacc);
            int same = bkey && akey && strcmp(bkey, akey) == 0;
            free(akey);
            if (same) {
                match = aacc;
                break;
            }
        }
        if (!match) {
            free(bkey);
            return 0;
        }
        if (!store_fixtures_codex_pool_equal(bacc, match)) {
            free(bkey);
            return 0;
        }
        free(bkey);
    }
    return 1;
}

int store_fixtures_auth_mode_is_0600(void)
{
    char *path = cred_store_file_path();
    if (!path)
        return 0;
    struct stat st;
    int rc = stat(path, &st) == 0 && (st.st_mode & 0777) == 0600;
    free(path);
    return rc;
}

int store_fixtures_inject_write_fault(void)
{
    char *path = cred_store_file_path();
    if (!path) {
        g_fault_mode = 0;
        return -1;
    }
    char *parent = parent_dir_of(path);

    if (geteuid() != 0) {
        if (chmod(parent, 0555) != 0) {
            free(parent);
            free(path);
            g_fault_mode = 0;
            return -1;
        }
        g_fault_mode = 1;
        free(g_fault_parent);
        g_fault_parent = parent;
        free(path);
        return 0;
    }

    /* Root fallback: a directory at the lock path makes store_lock's open() fail EISDIR. */
    char *lock_path = xasprintf("%s.lock", path);
    struct stat lst;
    if (stat(lock_path, &lst) == 0 && !S_ISDIR(lst.st_mode))
        unlink(lock_path);
    if (mkdir(lock_path, 0755) != 0 && errno != EEXIST) {
        free(lock_path);
        free(parent);
        free(path);
        g_fault_mode = 0;
        return -1;
    }
    /* Ensure the path is actually a directory (not a stale regular file). */
    if (stat(lock_path, &lst) != 0 || !S_ISDIR(lst.st_mode)) {
        free(lock_path);
        free(parent);
        free(path);
        g_fault_mode = 0;
        return -1;
    }
    g_fault_mode = 2;
    free(g_fault_parent);
    g_fault_parent = parent;
    free(lock_path);
    free(path);
    return 0;
}

void store_fixtures_clear_write_fault(void)
{
    char *path = cred_store_file_path();
    if (!path)
        return;
    char *parent = parent_dir_of(path);

    if (g_fault_mode == 1) {
        chmod(parent, 0700);
    } else if (g_fault_mode == 2) {
        char *lock_path = xasprintf("%s.lock", path);
        rmdir(lock_path);
        free(lock_path);
    }
    g_fault_mode = 0;
    free(g_fault_parent);
    g_fault_parent = NULL;
    free(parent);
    free(path);
}

char *store_fixtures_auth_path(void)
{
    return cred_store_file_path();
}

/* Local-only HTTPS CONNECT mock for auth.openai.com and chatgpt.com: curl reaches our 127.0.0.1
 * proxy via HTTPS_PROXY, receives a certificate for either host signed by a throwaway local CA
 * trusted through CURL_CA_BUNDLE, and never leaves loopback. */
static pid_t https_mock_pid = -1;
static int https_mock_port = -1;
static char https_mock_dir[512];
static char saved_ca_bundle[512];
static char saved_https_proxy[512];
static char saved_https_proxy_lc[512];
static char saved_no_proxy[512];
static char saved_no_proxy_lc[512];
static int have_saved_ca_bundle;

void stop_https_token_mock(void)
{
    if (https_mock_pid > 0) {
        kill(https_mock_pid, SIGTERM);
        while (waitpid(https_mock_pid, NULL, 0) < 0) {
        }
        https_mock_pid = -1;
    }
    if (have_saved_ca_bundle) {
        setenv("CURL_CA_BUNDLE", saved_ca_bundle, 1);
        have_saved_ca_bundle = 0;
    } else {
        unsetenv("CURL_CA_BUNDLE");
    }
    if (saved_https_proxy[0])
        setenv("HTTPS_PROXY", saved_https_proxy, 1);
    else
        unsetenv("HTTPS_PROXY");
    if (saved_https_proxy_lc[0])
        setenv("https_proxy", saved_https_proxy_lc, 1);
    else
        unsetenv("https_proxy");
    if (saved_no_proxy[0])
        setenv("NO_PROXY", saved_no_proxy, 1);
    else
        unsetenv("NO_PROXY");
    if (saved_no_proxy_lc[0])
        setenv("no_proxy", saved_no_proxy_lc, 1);
    else
        unsetenv("no_proxy");
    ca_init();
}

static void mock_run_cmd_checked(const char *cmd)
{
    EXPECT(system(cmd) == 0);
}

int start_https_token_mock(const char *initial_script)
{
    if (https_mock_pid > 0) {
        char *script_path = xasprintf("%s/script.json", https_mock_dir);
        FILE *f = fopen(script_path, "w");
        EXPECT(f != NULL);
        fputs(initial_script, f);
        fclose(f);
        free(script_path);
        return https_mock_port;
    }

    char *dir = t_tempdir();
    snprintf(https_mock_dir, sizeof(https_mock_dir), "%s", dir);

    const char *ca_env = getenv("CURL_CA_BUNDLE");
    if (ca_env) {
        have_saved_ca_bundle = 1;
        snprintf(saved_ca_bundle, sizeof(saved_ca_bundle), "%s", ca_env);
    }
    const char *hp = getenv("HTTPS_PROXY");
    if (hp)
        snprintf(saved_https_proxy, sizeof(saved_https_proxy), "%s", hp);
    hp = getenv("https_proxy");
    if (hp)
        snprintf(saved_https_proxy_lc, sizeof(saved_https_proxy_lc), "%s", hp);
    const char *np = getenv("NO_PROXY");
    if (np)
        snprintf(saved_no_proxy, sizeof(saved_no_proxy), "%s", np);
    np = getenv("no_proxy");
    if (np)
        snprintf(saved_no_proxy_lc, sizeof(saved_no_proxy_lc), "%s", np);

    char *cmd;
    cmd = xasprintf("openssl req -x509 -newkey rsa:2048 -sha256 -nodes -keyout '%s/ca.key' "
                    "-out '%s/ca.pem' -days 1 -subj '/CN=HAX Local Test CA' >/dev/null 2>&1",
                    https_mock_dir, https_mock_dir);
    mock_run_cmd_checked(cmd);
    free(cmd);
    cmd = xasprintf("openssl req -newkey rsa:2048 -sha256 -nodes -keyout '%s/srv.key' "
                    "-out '%s/srv.csr' -subj '/CN=auth.openai.com' >/dev/null 2>&1",
                    https_mock_dir, https_mock_dir);
    mock_run_cmd_checked(cmd);
    free(cmd);
    char *ext_path = xasprintf("%s/ext.cnf", https_mock_dir);
    FILE *ext = fopen(ext_path, "w");
    EXPECT(ext != NULL);
    fputs("subjectAltName=DNS:auth.openai.com,DNS:chatgpt.com\nextendedKeyUsage=serverAuth\n", ext);
    fclose(ext);
    free(ext_path);
    cmd = xasprintf("openssl x509 -req -sha256 -in '%s/srv.csr' -CA '%s/ca.pem' "
                    "-CAkey '%s/ca.key' -CAcreateserial -out '%s/srv.pem' -days 1 "
                    "-extfile '%s/ext.cnf' >/dev/null 2>&1",
                    https_mock_dir, https_mock_dir, https_mock_dir, https_mock_dir, https_mock_dir);
    mock_run_cmd_checked(cmd);
    free(cmd);

    char *py_path = xasprintf("%s/proxy.py", https_mock_dir);
    FILE *py = fopen(py_path, "w");
    EXPECT(py != NULL);
    fputs("import socket, ssl, sys, json, os, time\n"
          "d = sys.argv[1]\n"
          "srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
          "srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)\n"
          "srv.bind(('127.0.0.1', 0))\n"
          "srv.listen(32)\n"
          "srv.settimeout(1.0)\n"
          "with open(os.path.join(d, 'port'), 'w') as f:\n"
          "    f.write(str(srv.getsockname()[1]))\n"
          "ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)\n"
          "ctx.load_cert_chain(os.path.join(d, 'srv.pem'), os.path.join(d, 'srv.key'))\n"
          "while True:\n"
          "    try:\n"
          "        c, _ = srv.accept()\n"
          "    except socket.timeout:\n"
          "        continue\n"
          "    except OSError:\n"
          "        break\n"
          "    tls = None\n"
          "    try:\n"
          "        buf = b''\n"
          "        while b'\\r\\n\\r\\n' not in buf:\n"
          "            ch = c.recv(4096)\n"
          "            if not ch: raise RuntimeError('eof')\n"
          "            buf += ch\n"
          "        c.sendall(b'HTTP/1.1 200 Connection Established\\r\\n\\r\\n')\n"
          "        tls = ctx.wrap_socket(c, server_side=True)\n"
          "        req = b''\n"
          "        while b'\\r\\n\\r\\n' not in req:\n"
          "            ch = tls.recv(4096)\n"
          "            if not ch: break\n"
          "            req += ch\n"
          "        hdr, _, body = req.partition(b'\\r\\n\\r\\n')\n"
          "        clen = 0\n"
          "        for line in hdr.split(b'\\r\\n'):\n"
          "            if line.lower().startswith(b'content-length:'):\n"
          "                clen = int(line.split(b':', 1)[1].strip())\n"
          "        while len(body) < clen:\n"
          "            ch = tls.recv(4096)\n"
          "            if not ch: break\n"
          "            body += ch\n"
          "        req_line = hdr.split(b'\\r\\n', 1)[0].decode('latin1')\n"
          "        req_path = req_line.split(' ')[1] if ' ' in req_line else ''\n"
          "        sc_path = os.path.join(d, 'script.json')\n"
          "        with open(sc_path) as f:\n"
          "            sc = json.load(f)\n"
          "        dirty = False\n"
          "        chosen = sc\n"
          "        if isinstance(sc.get('seq'), list) and len(sc['seq']) > 0:\n"
          "            chosen = sc['seq'].pop(0)\n"
          "            dirty = True\n"
          "        else:\n"
          "            for k, pv in sc.get('paths', {}).items():\n"
          "                if k in req_path:\n"
          "                    if isinstance(pv, list) and len(pv) > 0:\n"
          "                        chosen = pv.pop(0)\n"
          "                        dirty = True\n"
          "                    elif isinstance(pv, dict):\n"
          "                        chosen = pv\n"
          "                    break\n"
          "        if dirty:\n"
          "            with open(sc_path, 'w') as f:\n"
          "                json.dump(sc, f)\n"
          "        if chosen.get('close'):\n"
          "            tls.close()\n"
          "            continue\n"
          "        body_out = chosen.get('body', '{}')\n"
          "        payload = body_out.encode()\n"
          "        st = chosen.get('status', 200)\n"
          "        if chosen.get('delay'):\n"
          "            time.sleep(float(chosen['delay']))\n"
          "        hdr_out = ('HTTP/1.1 %d X\\r\\nContent-Type: application/json\\r\\n"
          "Content-Length: %d\\r\\nConnection: close\\r\\n\\r\\n' % (st, len(payload))).encode()\n"
          "        tls.sendall(hdr_out + payload)\n"
          "        tls.close()\n"
          "    except Exception:\n"
          "        try:\n"
          "            (tls if tls is not None else c).close()\n"
          "        except Exception:\n"
          "            pass\n",
          py);
    fclose(py);
    free(py_path);

    char *script_path = xasprintf("%s/script.json", https_mock_dir);
    FILE *sf = fopen(script_path, "w");
    EXPECT(sf != NULL);
    fputs(initial_script, sf);
    fclose(sf);
    free(script_path);

    https_mock_pid = fork();
    EXPECT(https_mock_pid >= 0);
    if (https_mock_pid == 0) {
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) {
            dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > STDERR_FILENO)
                close(devnull);
        }
        char script_buf[600];
        snprintf(script_buf, sizeof(script_buf), "%s/proxy.py", https_mock_dir);
        char dir_buf[512];
        snprintf(dir_buf, sizeof(dir_buf), "%s", https_mock_dir);
        char *args[] = {(char *)"python3", script_buf, dir_buf, NULL};
        execvp("python3", args);
        execl("/etc/profiles/per-user/digi4care/bin/python3", "python3", script_buf, dir_buf,
              (char *)NULL);
        _exit(127);
    }

    char *port_path = xasprintf("%s/port", https_mock_dir);
    int port = -1;
    for (int i = 0; i < 500; i++) {
        FILE *pf = fopen(port_path, "r");
        if (pf) {
            if (fscanf(pf, "%d", &port) != 1)
                port = -1;
            fclose(pf);
            if (port > 0)
                break;
        }
        struct timespec ts = {0, 10000000L};
        nanosleep(&ts, NULL);
    }
    free(port_path);
    EXPECT(port > 0);
    https_mock_port = port;

    char *bundle = xasprintf("%s/ca.pem", https_mock_dir);
    setenv("CURL_CA_BUNDLE", bundle, 1);
    free(bundle);
    char *proxy_url = xasprintf("http://127.0.0.1:%d", https_mock_port);
    setenv("HTTPS_PROXY", proxy_url, 1);
    setenv("https_proxy", proxy_url, 1);
    free(proxy_url);
    unsetenv("NO_PROXY");
    unsetenv("no_proxy");
    ca_init();
    atexit(stop_https_token_mock);
    return https_mock_port;
}

void set_token_mock_script(int status, const char *body)
{
    char *script_path = xasprintf("%s/script.json", https_mock_dir);
    FILE *sf = fopen(script_path, "w");
    EXPECT(sf != NULL);
    json_t *jbody = json_string(body);
    char *esc = json_dumps(jbody, JSON_ENCODE_ANY | JSON_ENSURE_ASCII);
    json_decref(jbody);
    EXPECT(esc != NULL);
    fprintf(sf, "{\"status\": %d, \"body\": %s}", status, esc);
    free(esc);
    fclose(sf);
    free(script_path);
}

void set_token_mock_script_json(const char *script_json)
{
    if (https_mock_pid <= 0) {
        start_https_token_mock(script_json);
        return;
    }
    char *script_path = xasprintf("%s/script.json", https_mock_dir);
    FILE *sf = fopen(script_path, "w");
    EXPECT(sf != NULL);
    fputs(script_json, sf);
    fclose(sf);
    free(script_path);
}