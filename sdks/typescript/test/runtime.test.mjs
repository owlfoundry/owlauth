import assert from "node:assert/strict";
import { once } from "node:events";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import test from "node:test";
import { inspect } from "node:util";

import { Client, OwlAuthError, pkceChallenge, validateCallback } from "../dist/index.js";

const corpus = JSON.parse(await readFile(new URL("../../spec/conformance.json", import.meta.url), "utf8"));
const { endpoints, callbacks, pkce } = corpus;
const config = {
  baseUrl: "https://auth.example", projectPublicId: "prj_test",
  applicationId: "app_test", publishableKey: "pk_test",
};
const access = endpoints.current_user.bearer;
const json = (value) => JSON.parse(JSON.stringify(value));
const codeIs = (code) => (error) => error instanceof OwlAuthError && error.code === code;

async function serve(t, handler) {
  const errors = [];
  const server = createServer(async (request, response) => {
    try { await handler(request, response); } catch (error) {
      errors.push(error);
      response.destroy();
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    assert.deepEqual(errors, []);
  });
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  return { baseUrl, client: new Client({ ...config, baseUrl, allowInsecureHttp: true }) };
}

async function requestBody(request) {
  const chunks = [];
  for await (const chunk of request) chunks.push(chunk);
  const text = Buffer.concat(chunks).toString();
  return text ? JSON.parse(text) : undefined;
}

test("RFC 7636 S256 golden vector", async () => {
  assert.equal(await pkceChallenge(pkce.verifier), pkce.challenge);
});

for (const vector of callbacks.cases) {
  test(`callback: ${vector.name}`, () => {
    const pending = { redirect_uri: vector.redirect_uri ?? callbacks.redirect_uri, state: callbacks.state };
    if (vector.error) assert.throws(() => validateCallback(vector.input, pending), codeIs(vector.error));
    else {
      const callback = validateCallback(vector.input, pending);
      assert.equal(callback.handoff_code, vector.handoff_code);
      assert.ok(!inspect(callback, { showHidden: true }).includes(vector.handoff_code));
    }
  });
}

test("exact HTTP wire contract for all endpoints", async (t) => {
  const cases = Object.values(endpoints);
  const starts = [];
  let count = 0;
  const { baseUrl, client } = await serve(t, async (request, response) => {
    const expected = cases[count++];
    assert.equal(request.method, expected.method);
    assert.equal(request.url, expected.path);
    assert.equal(request.headers.accept, "application/json");
    assert.equal(request.headers.authorization, expected.bearer && `Bearer ${expected.bearer}`);
    assert.equal(request.headers.cookie, undefined);
    const body = await requestBody(request);
    if (expected === endpoints.start_login) {
      starts.push(body);
      assert.deepEqual({ ...body, pkce_challenge: pkce.challenge, state: callbacks.state }, expected.request);
    } else {
      assert.deepEqual(body, expected.request);
    }
    if (body) assert.equal(request.headers["content-type"], "application/json");
    const reply = expected.response && { ...expected.response };
    if (reply?.hosted_url) reply.hosted_url = baseUrl + new URL(reply.hosted_url).pathname;
    response.writeHead(expected.status, { "content-type": "application/json", "set-cookie": "ignored=1; Path=/" });
    response.end(reply && JSON.stringify(reply));
  });
  assert.deepEqual(await client.getConfig(), endpoints.config.response);
  assert.deepEqual(await client.getJwks(), endpoints.jwks.response);
  const pending = await client.startLogin(callbacks.redirect_uri);
  assert.equal(pending.hosted_url, baseUrl + new URL(endpoints.start_login.response.hosted_url).pathname);
  assert.equal(pending.expires_at, endpoints.start_login.response.expires_at);
  assert.equal(pending.state, starts[0].state);
  assert.match(pending.state, /^[\w-]{43}$/);
  assert.match(pending.pkce_verifier, /^[\w-]{43}$/);
  assert.notEqual(pending.state, pending.pkce_verifier);
  assert.equal(starts[0].pkce_challenge, await pkceChallenge(pending.pkce_verifier));
  assert.equal(json(pending).pkce_verifier, pending.pkce_verifier);
  for (const secret of [pending.hosted_url, pending.state, pending.pkce_verifier]) {
    assert.ok(!inspect(pending, { showHidden: true }).includes(secret));
  }
  const tokens = await client.completeLogin(callbacks.cases[0].input, {
    ...json(pending), state: callbacks.state, pkce_verifier: pkce.verifier,
  });
  assert.deepEqual(json(tokens), endpoints.exchange_handoff.response);
  assert.ok(!inspect(tokens).includes(tokens.access_token));
  assert.ok(!inspect(tokens).includes(tokens.refresh_token));
  const next = await client.refresh(tokens.refresh_token);
  assert.deepEqual(json(next), endpoints.refresh.response);
  const renewed = await client.renew(next.refresh_token);
  assert.deepEqual({ ...json(renewed.tokens), idle_renewal_available: renewed.idle_renewal_available }, endpoints.renew.response);
  assert.ok(!inspect(renewed).includes(renewed.tokens.refresh_token));
  assert.deepEqual(await client.currentUser(tokens.access_token), endpoints.current_user.response);
  assert.equal(await client.logout(access), undefined);
  const logout = await client.prepareBrowserLogout(access, callbacks.redirect_uri);
  const expectedLogout = endpoints.prepare_browser_logout.response;
  assert.deepEqual(json(logout), { ...expectedLogout, hosted_url: baseUrl + new URL(expectedLogout.hosted_url).pathname });
  assert.ok(!inspect(logout).includes(logout.hosted_url));
  assert.equal(count, cases.length);
});

test("serializes explicit hosted options for login and browser logout", async (t) => {
  const { start_login: login, prepare_browser_logout: logout } = corpus.hosted_options;
  let calls = 0;
  const { baseUrl, client } = await serve(t, async (request, response) => {
    const options = calls++ === 0 ? login : logout;
    const vector = options === login ? endpoints.start_login : endpoints.prepare_browser_logout;
    const actual = await requestBody(request);
    if (options === login) {
      actual.state = callbacks.state;
      actual.pkce_challenge = pkce.challenge;
    }
    assert.equal(request.method, vector.method);
    assert.equal(request.url, vector.path);
    assert.deepEqual(actual, { ...vector.request, ...options });
    response.writeHead(vector.status, { "Content-Type": "application/json" });
    response.end(JSON.stringify({ ...vector.response, hosted_url: baseUrl + new URL(vector.response.hosted_url).pathname }));
  });
  await client.startLogin(callbacks.redirect_uri, { ui_locale: login.ui_locale, provider_key: login.provider_key });
  await client.prepareBrowserLogout(access, callbacks.redirect_uri, { ui_locale: logout.ui_locale });
  assert.equal(calls, 2);
});

for (const vector of corpus.errors) {
  test(`error envelope: HTTP ${vector.status}`, async (t) => {
    const { client } = await serve(t, (_, response) => {
      response.writeHead(vector.status);
      response.end(typeof vector.body === "string" ? vector.body : JSON.stringify(vector.body));
    });
    await assert.rejects(client.getConfig(), (error) => {
      assert.ok(error instanceof OwlAuthError);
      assert.deepEqual({ code: error.code, message: error.message, status: error.status,
        request_id: error.requestId, retryable: error.retryable }, vector.expected);
      return true;
    });
  });
}

test("default HTTPS and explicit loopback HTTP", () => {
  const invalid = codeIs("invalid_configuration");
  for (const baseUrl of ["http://127.0.0.1", "https://user:pass@auth.example", "https://auth.example?#"]) {
    assert.throws(() => new Client({ ...config, baseUrl }), invalid);
  }
  for (const baseUrl of ["http://auth.example", "http://127.1", "http:///127.0.0.1"]) {
    assert.throws(() => new Client({ ...config, baseUrl, allowInsecureHttp: true }), invalid);
  }
  assert.doesNotThrow(() => new Client({ ...config, baseUrl: "http://[::1]:8765/base", allowInsecureHttp: true }));
});

test("redirect not followed even with a bearer token", async (t) => {
  let calls = 0;
  const { client } = await serve(t, (request, response) => {
    calls++;
    assert.equal(request.headers.authorization, `Bearer ${access}`);
    response.writeHead(307, { location: "/leak" }).end();
  });
  await assert.rejects(client.currentUser(access), codeIs("redirect_rejected"));
  assert.equal(calls, 1);
});

test("timeout also covers reading the body", async (t) => {
  const { baseUrl } = await serve(t, (_, response) => { response.writeHead(200).write("{"); });
  const client = new Client({ ...config, baseUrl, allowInsecureHttp: true, timeoutMs: 75 });
  await assert.rejects(client.getConfig(), (error) => codeIs("timeout")(error) && error.retryable);
});

test("bounded body on a chunked response", async (t) => {
  const { client } = await serve(t, (_, response) => {
    response.writeHead(200).write("x".repeat(1024 * 1024));
    response.end("x");
  });
  await assert.rejects(client.getConfig(), codeIs("response_too_large"));
});

test("injectable fetch receives no-follow options and redacts echoed input", async () => {
  const client = new Client({ ...config, fetch: async (url, request) => {
    assert.equal(url, config.baseUrl + endpoints.current_user.path);
    assert.equal(request.headers.authorization, `Bearer ${access}`);
    assert.equal(request.redirect, "manual");
    assert.equal(request.credentials, "omit");
    return Response.json({ code: "unauthorized", message: `bad ${access}`, request_id: access }, { status: 401 });
  } });
  await assert.rejects(client.currentUser(access), (error) => {
    assert.ok(codeIs("unauthorized")(error));
    assert.equal(error.requestId, "[redacted]");
    assert.ok(!inspect(error).includes(access));
    return true;
  });
});

test("rejects a user projection from another application", async () => {
  const client = new Client({ ...config, fetch: async () =>
    Response.json({ ...endpoints.current_user.response, application_id: "app_other" }) });
  await assert.rejects(client.currentUser(access), codeIs("invalid_response"));
});

test("rejects unexpected success statuses and invalid payloads", async () => {
  const invalidBrand = {
    ...endpoints.config.response,
    providers: [{ key: "google", display_name: "Google", kind: "oidc", brand: 123 }],
  };
  for (const [status, value] of [
    [201, endpoints.config.response],
    [200, { invalid: true }],
    [200, invalidBrand],
  ]) {
    const client = new Client({ ...config, fetch: async () => Response.json(value, { status }) });
    await assert.rejects(client.getConfig(), codeIs("invalid_response"));
  }
});

test("accepts null provider brand alongside omitted and string brands", async () => {
  const payload = {
    ...endpoints.config.response,
    providers: [{ key: "corp", display_name: "Company OIDC", kind: "oidc", brand: null }],
  };
  const client = new Client({ ...config, fetch: async () => Response.json(payload) });
  assert.deepEqual(await client.getConfig(), payload);
});
