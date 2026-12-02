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
    } catch (error) {
        console.error('AI Unlocker: could not read Gemini PAID config', error);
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
    }
}
/* End AI Unlocker paid Gemini proxy */
