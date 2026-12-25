/* AI Unlocker paid Codex VS Code proxy */
{
    const aiuFs = require('node:fs');
    const aiuPath = require('node:path');
    const aiuCp = require('node:child_process');
    const aiuHttp = require('node:http');
    const aiuHttps = require('node:https');
    const aiuStream = require('node:stream');

    const aiuCodexExes = new Set([
        'codex.exe',
        'codex-exec-server.exe',
        'codex-code-mode-host.exe',
        'codex-voice-host.exe',
    ]);

    const aiuReadCodexPort = () => {
        try {
            const local = process.env.LOCALAPPDATA;
            if (!local) return null;
            const dir = aiuPath.join(local, 'AGUnlocker');
            const marker = aiuPath.join(dir, 'paid-proxy-enabled');
            const policyPath = aiuPath.join(dir, 'paid-wfp-state.json');
            if (!aiuFs.existsSync(marker) || !aiuFs.existsSync(policyPath)) return null;
            const active = aiuFs.readFileSync(marker, 'utf8');
            if (!active.includes('"codex-vscode"')) return null;
            const policy = JSON.parse(aiuFs.readFileSync(policyPath, 'utf8'));
            if (
                Array.isArray(policy.apps)
                && policy.apps.includes('codex-vscode')
                && Number.isInteger(policy.port)
                && policy.port >= 1
                && policy.port <= 65535
            ) {
                return policy.port;
            }
        } catch (_) {}
        return null;
    };

    const aiuNormalizePath = value => String(value || '').replace(/\//g, '\\').toLowerCase();

    const aiuIsCodexBinary = cmd => {
        if (typeof cmd !== 'string' || !cmd.trim()) return false;
        const norm = aiuNormalizePath(cmd);
        if (norm.includes('\\windowsapps\\openai.codex_')) return false;
        const base = aiuPath.win32.basename(norm);
        if (aiuCodexExes.has(base)) return true;
        return norm.includes('\\extensions\\openai.chatgpt-') && base.endsWith('.exe');
    };

    const aiuApplyProxyEnv = (options, port) => {
        const proxy = 'http://127.0.0.1:' + port;
        const nextOpts = options && typeof options === 'object' ? Object.assign({}, options) : {};
        const nextEnv = Object.assign({}, nextOpts.env || process.env);
        nextEnv.HTTP_PROXY = proxy;
        nextEnv.http_proxy = proxy;
        nextEnv.HTTPS_PROXY = proxy;
        nextEnv.https_proxy = proxy;
        nextEnv.ALL_PROXY = proxy;
        nextEnv.all_proxy = proxy;
        nextEnv.WS_PROXY = proxy;
        nextEnv.ws_proxy = proxy;
        nextEnv.WSS_PROXY = proxy;
        nextEnv.wss_proxy = proxy;
        nextEnv.NO_PROXY = 'localhost,127.0.0.1,::1';
        nextEnv.no_proxy = 'localhost,127.0.0.1,::1';
        nextOpts.env = nextEnv;
        return nextOpts;
    };

    const aiuWrapSpawn = orig => {
        const wrapped = function (command, args, options) {
            if (!aiuIsCodexBinary(command)) {
                return orig.apply(this, arguments);
            }
            const port = aiuReadCodexPort();
            if (port === null) {
                return orig.apply(this, arguments);
            }
            if (Array.isArray(args)) {
                return orig.call(this, command, args, aiuApplyProxyEnv(options, port));
            }
            if (args && typeof args === 'object') {
                return orig.call(this, command, aiuApplyProxyEnv(args, port));
            }
            if (args === undefined) {
                return orig.call(this, command, [], aiuApplyProxyEnv(options, port));
            }
            return orig.call(this, command, args, aiuApplyProxyEnv(options, port));
        };
        Object.defineProperty(wrapped, '__aiuCodexWrapped', { value: true });
        return wrapped;
    };

    if (aiuCp && typeof aiuCp.spawn === 'function' && !aiuCp.spawn.__aiuCodexWrapped) {
        aiuCp.spawn = aiuWrapSpawn(aiuCp.spawn);
    }
    if (aiuCp && typeof aiuCp.spawnSync === 'function' && !aiuCp.spawnSync.__aiuCodexWrapped) {
        aiuCp.spawnSync = aiuWrapSpawn(aiuCp.spawnSync);
    }

    const aiuMatchesOpenAiHost = hostname => {
        const h = String(hostname || '').toLowerCase().replace(/\.$/, '');
        return h === 'openai.com'
            || h.endsWith('.openai.com')
            || h === 'chatgpt.com'
            || h.endsWith('.chatgpt.com')
            || h === 'chatgpt-staging.com'
            || h.endsWith('.chatgpt-staging.com')
            || h === 'oaistatic.com'
            || h.endsWith('.oaistatic.com')
            || h === 'oaiusercontent.com'
            || h.endsWith('.oaiusercontent.com');
    };

    const aiuAbortError = () => {
        const err = new Error('The operation was aborted.');
        err.name = 'AbortError';
        return err;
    };

    const aiuHeadersToObject = headers => {
        const out = {};
        if (!headers) return out;
        if (typeof headers.forEach === 'function') {
            headers.forEach((value, key) => {
                const k = String(key).toLowerCase();
                if (k === 'host' || k === 'connection') return;
                out[key] = value;
            });
            return out;
        }
        if (Array.isArray(headers)) {
            for (const pair of headers) {
                if (Array.isArray(pair) && pair.length >= 2) {
                    const k = String(pair[0]).toLowerCase();
                    if (k === 'host' || k === 'connection') continue;
                    out[pair[0]] = pair[1];
                }
            }
            return out;
        }
        for (const [key, value] of Object.entries(headers)) {
            const k = key.toLowerCase();
            if (k === 'host' || k === 'connection') continue;
            if (value !== undefined) out[key] = value;
        }
        return out;
    };

    const aiuNodeHeadersToWeb = rawHeaders => {
        const h = new Headers();
        if (!rawHeaders) return h;
        for (const [key, value] of Object.entries(rawHeaders)) {
            if (value === undefined) continue;
            if (Array.isArray(value)) {
                for (const item of value) h.append(key, String(item));
            } else {
                h.set(key, String(value));
            }
        }
        return h;
    };

    const aiuBufferBody = async body => {
        if (body === null || body === undefined) return null;
        if (typeof body === 'string') return Buffer.from(body, 'utf8');
        if (Buffer.isBuffer(body)) return body;
        if (body instanceof Uint8Array) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
        if (body instanceof ArrayBuffer) return Buffer.from(body);
        if (ArrayBuffer.isView(body)) return Buffer.from(body.buffer, body.byteOffset, body.byteLength);
        if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) {
            return Buffer.from(body.toString(), 'utf8');
        }
        if (typeof Blob !== 'undefined' && body instanceof Blob) {
            return Buffer.from(await body.arrayBuffer());
        }
        if (typeof body.getReader === 'function') {
            const reader = body.getReader();
            const chunks = [];
            while (true) {
                const step = await reader.read();
                if (step.done) break;
                if (step.value !== undefined) chunks.push(Buffer.from(step.value));
            }
            return Buffer.concat(chunks);
        }
        if (typeof body[Symbol.asyncIterator] === 'function') {
            const chunks = [];
            for await (const chunk of body) {
                chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
            }
            return Buffer.concat(chunks);
        }
        return Buffer.from(String(body), 'utf8');
    };

    const aiuHasHeader = (obj, name) => Object.keys(obj).some(k => k.toLowerCase() === name);

    const aiuDeleteHeader = (obj, name) => {
        for (const k of Object.keys(obj)) {
            if (k.toLowerCase() === name) delete obj[k];
        }
    };

    const aiuSingleProxiedRequest = (url, method, headers, bodyBuf, port, signal) => new Promise((resolve, reject) => {
        if (signal && signal.aborted) {
            reject(signal.reason || aiuAbortError());
            return;
        }
        const isHttps = url.protocol === 'https:';
        const targetPort = url.port ? Number(url.port) : (isHttps ? 443 : 80);
        const hostHeader = url.port ? (url.hostname + ':' + url.port) : url.hostname;
        const reqHeaders = Object.assign({}, headers);
        reqHeaders.Host = hostHeader;
        if (bodyBuf && bodyBuf.length > 0 && !aiuHasHeader(reqHeaders, 'content-length') && !aiuHasHeader(reqHeaders, 'transfer-encoding')) {
            reqHeaders['Content-Length'] = String(bodyBuf.length);
        }
        let settled = false;
        let activeConnect = null;
        let activeReq = null;
        let activeSocket = null;
        const cleanup = () => {
            if (signal) signal.removeEventListener('abort', onAbort);
        };
        const fail = err => {
            if (settled) return;
            settled = true;
            cleanup();
            if (activeReq) activeReq.destroy();
            if (activeConnect) activeConnect.destroy();
            if (activeSocket) activeSocket.destroy();
            reject(err);
        };
        const onAbort = () => fail(signal.reason || aiuAbortError());
        if (signal) signal.addEventListener('abort', onAbort, { once: true });

        const sendUpstream = req => {
            activeReq = req;
            req.on('error', fail);
            req.on('response', res => {
                if (settled) {
                    res.resume();
                    return;
                }
                settled = true;
                cleanup();
                resolve(res);
            });
            if (bodyBuf && bodyBuf.length > 0) req.write(bodyBuf);
            req.end();
        };

        if (!isHttps) {
            const req = aiuHttp.request({
                host: '127.0.0.1',
                port,
                method,
                path: url.toString(),
                headers: reqHeaders,
                agent: false,
            });
            sendUpstream(req);
            return;
        }

        const connectReq = aiuHttp.request({
            host: '127.0.0.1',
            port,
            method: 'CONNECT',
            path: url.hostname + ':' + targetPort,
            headers: { Host: url.hostname + ':' + targetPort },
            agent: false,
        });
        activeConnect = connectReq;
        connectReq.on('error', fail);
        connectReq.on('connect', (res, socket, head) => {
            activeSocket = socket;
            if (res.statusCode !== 200) {
                socket.destroy();
                fail(new Error('Proxy CONNECT failed with status ' + res.statusCode));
                return;
            }
            if (head && head.length > 0) socket.unshift(head);
            const req = aiuHttps.request({
                socket,
                servername: url.hostname,
                hostname: url.hostname,
                port: targetPort,
                method,
                path: url.pathname + url.search,
                headers: reqHeaders,
                agent: false,
            });
            sendUpstream(req);
        });
        connectReq.end();
    });

    const aiuProxiedFetch = async (urlObj, init, origReq, port) => {
        const method = String((init && init.method) || (origReq && origReq.method) || 'GET').toUpperCase();
        const redirectMode = String((init && init.redirect) || (origReq && origReq.redirect) || 'follow');
        const signal = (init && init.signal) || (origReq && origReq.signal) || undefined;
        let headers = aiuHeadersToObject((init && init.headers) !== undefined ? init.headers : (origReq && origReq.headers));
        let bodySource;
        if (init && Object.prototype.hasOwnProperty.call(init, 'body')) {
            bodySource = init.body;
        } else if (origReq && method !== 'GET' && method !== 'HEAD') {
            bodySource = origReq.body;
        }
        let bodyBuf = (method === 'GET' || method === 'HEAD') ? null : await aiuBufferBody(bodySource);
        let currentUrl = urlObj;
        let currentMethod = method;
        const maxRedirects = 20;

        for (let hop = 0; hop <= maxRedirects; hop++) {
            const nodeRes = await aiuSingleProxiedRequest(currentUrl, currentMethod, headers, bodyBuf, port, signal);
            const status = nodeRes.statusCode || 500;
            const statusText = nodeRes.statusMessage || '';
            const location = nodeRes.headers && nodeRes.headers.location;
            const isRedirect = (status === 301 || status === 302 || status === 303 || status === 307 || status === 308) && Boolean(location);

            if (isRedirect && redirectMode === 'error') {
                nodeRes.resume();
                throw new TypeError('Failed to fetch: redirect not allowed');
            }
            if (isRedirect && redirectMode === 'follow') {
                nodeRes.resume();
                if (hop === maxRedirects) {
                    throw new TypeError('Failed to fetch: too many redirects');
                }
                const nextUrl = new URL(String(location), currentUrl);
                if (nextUrl.origin !== currentUrl.origin) {
                    aiuDeleteHeader(headers, 'authorization');
                    aiuDeleteHeader(headers, 'cookie');
                }
                if (status === 303 || ((status === 301 || status === 302) && currentMethod === 'POST')) {
                    currentMethod = 'GET';
                    bodyBuf = null;
                    aiuDeleteHeader(headers, 'content-length');
                    aiuDeleteHeader(headers, 'content-type');
                    aiuDeleteHeader(headers, 'transfer-encoding');
                }
                currentUrl = nextUrl;
                continue;
            }

            const webHeaders = aiuNodeHeadersToWeb(nodeRes.headers);
            const nullBody = currentMethod === 'HEAD' || status === 101 || status === 204 || status === 205 || status === 304;
            if (nullBody) {
                nodeRes.resume();
                return new Response(null, { status, statusText, headers: webHeaders });
            }
            const webBody = aiuStream.Readable.toWeb(nodeRes);
            return new Response(webBody, { status, statusText, headers: webHeaders });
        }
        throw new TypeError('Failed to fetch: too many redirects');
    };

    if (typeof globalThis.fetch === 'function' && !globalThis.fetch.__aiuCodexWrapped) {
        const origFetch = globalThis.fetch;
        const wrappedFetch = function (input, init) {
            const port = aiuReadCodexPort();
            if (port !== null) {
                try {
                    const isReq = typeof Request !== 'undefined' && input instanceof Request;
                    const rawUrl = typeof input === 'string'
                        ? input
                        : (input instanceof URL ? input.toString() : (input && input.url ? String(input.url) : ''));
                    if (rawUrl) {
                        const parsed = new URL(rawUrl);
                        if (
                            (parsed.protocol === 'https:' || parsed.protocol === 'http:')
                            && aiuMatchesOpenAiHost(parsed.hostname)
                        ) {
                            return aiuProxiedFetch(parsed, init, isReq ? input : null, port);
                        }
                    }
                } catch (_) {}
            }
            return origFetch.call(this, input, init);
        };
        Object.defineProperty(wrappedFetch, '__aiuCodexWrapped', { value: true });
        globalThis.fetch = wrappedFetch;
    }
}
/* End AI Unlocker paid Codex VS Code proxy */
