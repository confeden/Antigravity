/* AI Unlocker paid Gemini proxy */
{
    const aiuElectron = require('electron');
    const aiuFs = require('node:fs');
    const aiuPath = require('node:path');
    const aiuApp = aiuElectron && aiuElectron.app;
    const aiuSession = aiuElectron && aiuElectron.session;
    const aiuLocal = process.env.LOCALAPPDATA;
    const aiuDir = aiuLocal && aiuPath.join(aiuLocal, 'AGUnlocker');
    const aiuMarker = aiuDir && aiuPath.join(aiuDir, 'paid-proxy-enabled');
    const aiuPolicy = aiuDir && aiuPath.join(aiuDir, 'paid-wfp-state.json');
    const aiuFreeMarker = aiuDir && aiuPath.join(aiuDir, 'free-gemini-enabled');

    let aiuPort = null;
    try {
        if (aiuApp && aiuMarker && aiuPolicy && aiuFs.existsSync(aiuMarker) && aiuFs.existsSync(aiuPolicy)) {
            const active = aiuFs.readFileSync(aiuMarker, 'utf8');
            if (active.includes('"gemini-desktop"')) {
                const policy = JSON.parse(aiuFs.readFileSync(aiuPolicy, 'utf8'));
                if (Array.isArray(policy.apps) && policy.apps.includes('gemini-desktop')
                    && Number.isInteger(policy.port) && policy.port >= 1 && policy.port <= 65535) {
                    aiuPort = policy.port;
                }
            }
        }
        if (aiuPort === null && aiuApp && aiuFreeMarker && aiuFs.existsSync(aiuFreeMarker)) {
            const freePolicy = JSON.parse(aiuFs.readFileSync(aiuFreeMarker, 'utf8'));
            if (Number.isInteger(freePolicy.port) && freePolicy.port >= 1 && freePolicy.port <= 65535) {
                aiuPort = freePolicy.port;
            }
        }
    } catch (error) {
        console.error('AI Unlocker: could not read Gemini proxy config', error);
    }

    if (aiuPort !== null && aiuApp) {
        const proxy = 'http://127.0.0.1:' + aiuPort;
        process.env.HTTP_PROXY = proxy;
        process.env.http_proxy = proxy;
        process.env.HTTPS_PROXY = proxy;
        process.env.https_proxy = proxy;
        process.env.ALL_PROXY = proxy;
        process.env.all_proxy = proxy;
        process.env.NO_PROXY = 'localhost,127.0.0.1,::1';
        process.env.no_proxy = 'localhost,127.0.0.1,::1';

        try {
            const aiuModule = require('node:module');
            if (aiuModule && typeof aiuModule._load === 'function' && !aiuModule._load.__aiuWrapped) {
                const origLoad = aiuModule._load;
                const wrappedAddons = new WeakMap();
                const wrapObjectWithOverride = (target, overrideKey, overrideValue) => {
                    const out = {};
                    for (const key of Reflect.ownKeys(target)) {
                        if (key === overrideKey) {
                            Object.defineProperty(out, key, {
                                value: overrideValue,
                                enumerable: true,
                                configurable: true,
                                writable: true,
                            });
                        } else {
                            Object.defineProperty(out, key, {
                                enumerable: true,
                                configurable: true,
                                get() {
                                    const value = Reflect.get(target, key, target);
                                    return typeof value === 'function' ? value.bind(target) : value;
                                },
                                set(value) {
                                    return Reflect.set(target, key, value, target);
                                },
                            });
                        }
                    }
                    return out;
                };
                const wrapInit = (origInit, origThis) => {
                    const wrappedInit = function (callback, params) {
                        const nextParams = params && typeof params === 'object'
                            ? Object.assign({}, params, { enableProxyResolver: true })
                            : { enableProxyResolver: true };
                        return origInit.call(origThis, callback, nextParams);
                    };
                    Object.defineProperty(wrappedInit, '__aiuWrapped', { value: true });
                    return wrappedInit;
                };
                const wrapNativeAddon = loaded => {
                    if (!loaded || typeof loaded !== 'object') return loaded;
                    const cached = wrappedAddons.get(loaded);
                    if (cached) return cached;
                    const origArgo = loaded.argoLib;
                    if (!origArgo || typeof origArgo.initialize !== 'function') return loaded;
                    if (origArgo.initialize.__aiuWrapped) return loaded;

                    const wrappedInit = wrapInit(origArgo.initialize, origArgo);
                    try {
                        origArgo.initialize = wrappedInit;
                        if (origArgo.initialize === wrappedInit) {
                            wrappedAddons.set(loaded, loaded);
                            return loaded;
                        }
                    } catch (_) {}

                    const wrappedArgo = wrapObjectWithOverride(origArgo, 'initialize', wrappedInit);
                    try {
                        loaded.argoLib = wrappedArgo;
                        if (loaded.argoLib === wrappedArgo) {
                            wrappedAddons.set(loaded, loaded);
                            return loaded;
                        }
                    } catch (_) {}

                    const wrappedAddon = wrapObjectWithOverride(loaded, 'argoLib', wrappedArgo);
                    wrappedAddons.set(loaded, wrappedAddon);
                    return wrappedAddon;
                };
                const wrappedLoad = function (request, _parent, _isMain) {
                    const loaded = origLoad.apply(this, arguments);
                    if (typeof request === 'string' && request.toLowerCase().endsWith('.node')) {
                        return wrapNativeAddon(loaded);
                    }
                    return loaded;
                };
                Object.defineProperty(wrappedLoad, '__aiuWrapped', { value: true });
                aiuModule._load = wrappedLoad;

                if (typeof process.dlopen === 'function' && !process.dlopen.__aiuWrapped) {
                    const origDlopen = process.dlopen;
                    const wrappedDlopen = function (mod, filename, flags) {
                        const res = origDlopen.apply(this, arguments);
                        try {
                            if (mod && mod.exports && mod.exports.argoLib
                                && typeof mod.exports.argoLib.initialize === 'function') {
                                mod.exports = wrapNativeAddon(mod.exports);
                            }
                        } catch (_) {}
                        return res;
                    };
                    Object.defineProperty(wrappedDlopen, '__aiuWrapped', { value: true });
                    process.dlopen = wrappedDlopen;
                }
            }
        } catch (error) {
            console.error('AI Unlocker: could not hook Gemini native proxy resolver', error);
        }
        const hostResolverRules = 'MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1';
        for (const key of ['proxy-server', 'proxy-bypass-list', 'no-proxy-server', 'proxy-pac-url', 'proxy-auto-detect', 'disable-quic', 'host-resolver-rules']) {
            aiuApp.commandLine.removeSwitch(key);
        }
        aiuApp.commandLine.appendSwitch('proxy-server', proxy);
        aiuApp.commandLine.appendSwitch('disable-quic');
        aiuApp.commandLine.appendSwitch('host-resolver-rules', hostResolverRules);

        if (typeof aiuApp.relaunch === 'function' && !aiuApp.relaunch.__aiuWrapped) {
            const origRelaunch = aiuApp.relaunch;
            const staleSwitches = new Set([
                '--proxy-server',
                '--proxy-bypass-list',
                '--no-proxy-server',
                '--proxy-pac-url',
                '--proxy-auto-detect',
                '--disable-quic',
                '--host-resolver-rules',
            ]);
            const valueSwitches = new Set([
                '--proxy-server',
                '--proxy-bypass-list',
                '--proxy-pac-url',
                '--host-resolver-rules',
            ]);
            const requiredArgs = [
                '--proxy-server=' + proxy,
                '--disable-quic',
                '--host-resolver-rules=' + hostResolverRules,
            ];
            const wrappedRelaunch = function (options) {
                const nextOptions = options && typeof options === 'object' ? Object.assign({}, options) : {};
                const rawArgs = Array.isArray(nextOptions.args) ? nextOptions.args : process.argv.slice(1);
                const filtered = [];
                for (let i = 0; i < rawArgs.length; i++) {
                    const arg = String(rawArgs[i]);
                    const eq = arg.indexOf('=');
                    const name = (eq === -1 ? arg : arg.slice(0, eq)).toLowerCase();
                    if (staleSwitches.has(name)) {
                        if (eq === -1 && valueSwitches.has(name) && i + 1 < rawArgs.length && !String(rawArgs[i + 1]).startsWith('--')) {
                            i++;
                        }
                        continue;
                    }
                    filtered.push(rawArgs[i]);
                }
                nextOptions.args = filtered.concat(requiredArgs);
                return origRelaunch.call(this, nextOptions);
            };
            Object.defineProperty(wrappedRelaunch, '__aiuWrapped', { value: true });
            aiuApp.relaunch = wrappedRelaunch;
        }

        const paid = { mode: 'fixed_servers', proxyRules: proxy, proxyBypassRules: '<local>' };
        const protectedOwners = new WeakSet();
        const protect = owner => {
            if (!owner || protectedOwners.has(owner) || typeof owner.setProxy !== 'function') return;
            protectedOwners.add(owner);
            const setProxy = owner.setProxy;
            owner.setProxy = () => setProxy.call(owner, paid);
            if (owner !== aiuApp) {
                Promise.resolve(setProxy.call(owner, paid)).catch(() => {});
            }
        };
        protect(aiuApp);
        aiuApp.on('session-created', protect);
        aiuApp.whenReady().then(() => {
            if (aiuSession && aiuSession.defaultSession) protect(aiuSession.defaultSession);
        }).catch(error => console.error('AI Unlocker: could not configure Gemini session proxy', error));

        const isGoogleAuthHost = h => (
            h === 'accounts.google.com'
            || /^accounts\.google\.(?:[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$/.test(h)
        );

        const isInternalGeminiUrl = raw => {
            try {
                const u = new URL(String(raw));
                if (u.protocol !== 'https:') return false;
                const h = u.hostname.toLowerCase();
                return isGoogleAuthHost(h)
                    || h === 'gemini.google.com'
                    || h === 'gemini.google'
                    || h === 'aistudio.google.com'
                    || h === 'makersuite.google.com'
                    || h === 'notebooklm.google.com'
                    || h === 'notebooklm.google'
                    || h === 'jules.google.com'
                    || h === 'jules.google'
                    || h === 'ai.studio';
            } catch (_) {
                return false;
            }
        };

        let lastInternalUrl = '';
        let lastInternalAt = 0;

        const pickGeminiWindow = wins => {
            const urlStarts = (win, prefix) => {
                try {
                    return win.webContents
                        && typeof win.webContents.getURL === 'function'
                        && win.webContents.getURL().toLowerCase().startsWith(prefix);
                } catch (_) {
                    return false;
                }
            };
            return wins.find(w => urlStarts(w, 'https://accounts.google.'))
                || wins.find(w => urlStarts(w, 'https://gemini.google.'))
                || wins.find(w => typeof w.isFocused === 'function' && w.isFocused())
                || wins.find(w => typeof w.isVisible === 'function' && w.isVisible())
                || wins[0];
        };

        const openInElectronWindow = url => {
            try {
                const now = Date.now();
                if (url === lastInternalUrl && now - lastInternalAt < 2000) return false;
                const BW = aiuElectron && aiuElectron.BrowserWindow;
                if (!BW || typeof BW.getAllWindows !== 'function') return false;
                const wins = BW.getAllWindows().filter(w => w && !w.isDestroyed());
                const win = pickGeminiWindow(wins);
                if (!win) return false;
                lastInternalUrl = url;
                lastInternalAt = now;
                win.loadURL(url).catch(() => {});
                if (typeof win.show === 'function') win.show();
                if (typeof win.focus === 'function') win.focus();
                return true;
            } catch (_) {
                return false;
            }
        };

        const aiuShell = aiuElectron && aiuElectron.shell;
        if (aiuShell && typeof aiuShell.openExternal === 'function') {
            const origOpenExternal = aiuShell.openExternal;
            aiuShell.openExternal = function (url, options) {
                if (isInternalGeminiUrl(url) && openInElectronWindow(url)) {
                    return Promise.resolve();
                }
                return origOpenExternal.call(this, url, options);
            };
        }

        const isCountryGoogleAuthUrl = raw => {
            try {
                const u = new URL(String(raw));
                if (u.protocol !== 'https:') return false;
                const h = u.hostname.toLowerCase();
                return /^accounts\.google\.(?:[a-z]{2}|co\.[a-z]{2}|com\.[a-z]{2})$/.test(h);
            } catch (_) {
                return false;
            }
        };

        aiuApp.on('web-contents-created', (_event, contents) => {
            if (!contents) return;
            for (const method of ['on', 'addListener', 'prependListener']) {
                if (typeof contents[method] !== 'function') continue;
                const origMethod = contents[method].bind(contents);
                contents[method] = function (eventName, listener) {
                    if ((eventName === 'will-redirect' || eventName === 'will-navigate') && typeof listener === 'function') {
                        const wrapped = function (event, url, ...rest) {
                            if (isCountryGoogleAuthUrl(url)) return;
                            return listener.call(this, event, url, ...rest);
                        };
                        return origMethod(eventName, wrapped);
                    }
                    return origMethod(eventName, listener);
                };
            }
            if (typeof contents.setWindowOpenHandler !== 'function') return;
            const origSetHandler = contents.setWindowOpenHandler.bind(contents);
            const wrapHandler = handler => details => {
                if (details && isInternalGeminiUrl(details.url)) {
                    contents.loadURL(details.url).catch(() => {});
                    return { action: 'deny' };
                }
                return typeof handler === 'function' ? handler(details) : { action: 'allow' };
            };
            origSetHandler(wrapHandler(null));
            contents.setWindowOpenHandler = handler => origSetHandler(wrapHandler(handler));
        });
    }
}
/* End AI Unlocker paid Gemini proxy */
