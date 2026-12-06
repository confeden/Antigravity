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
        for (const key of ['proxy-server', 'proxy-bypass-list', 'no-proxy-server', 'proxy-pac-url', 'proxy-auto-detect', 'disable-quic', 'host-resolver-rules']) {
            aiuApp.commandLine.removeSwitch(key);
        }
        aiuApp.commandLine.appendSwitch('proxy-server', proxy);
        aiuApp.commandLine.appendSwitch('disable-quic');
        aiuApp.commandLine.appendSwitch('host-resolver-rules', 'MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1');

        const paid = { mode: 'fixed_servers', proxyRules: proxy, proxyBypassRules: '<local>' };
        const protectedOwners = new WeakSet();
        const protect = owner => {
            if (!owner || protectedOwners.has(owner) || typeof owner.setProxy !== 'function') return;
            protectedOwners.add(owner);
            const setProxy = owner.setProxy;
            owner.setProxy = () => setProxy.call(owner, paid);
        };
        protect(aiuApp);
        aiuApp.on('session-created', protect);
        aiuApp.whenReady().then(() => {
            if (aiuSession && aiuSession.defaultSession) protect(aiuSession.defaultSession);
        }).catch(error => console.error('AI Unlocker: could not configure Gemini session proxy', error));

        const isInternalGeminiUrl = raw => {
            try {
                const u = new URL(String(raw));
                if (u.protocol !== 'https:') return false;
                const h = u.hostname.toLowerCase();
                return h === 'gemini.google.com'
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

        const openInElectronWindow = url => {
            try {
                const BW = aiuElectron && aiuElectron.BrowserWindow;
                if (!BW || typeof BW.getAllWindows !== 'function') return false;
                const wins = BW.getAllWindows().filter(w => w && !w.isDestroyed());
                const win = wins[0];
                if (!win) return false;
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

        aiuApp.on('web-contents-created', (_event, contents) => {
            if (!contents || typeof contents.setWindowOpenHandler !== 'function') return;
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
