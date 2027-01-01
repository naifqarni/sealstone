// Sealstone extension: background service worker. It holds no keys and
// sees no files' contents. Three jobs:
//
// * Downloads: the website's download service worker (assets/dl/sw.js,
//   unchanged, put in front of this file by build.sh) turns checked file
//   bytes from the key-holding worker into an ordinary browser download, so
//   large files go to disk as they arrive. It is joined in rather than
//   loaded with importScripts, which Trusted Types would refuse here.
// * Reloads: the app's screens have addresses like /settings. A reload of
//   one is answered with the app's own index.html from the extension, never
//   with anything from the network.
// * The toolbar button opens the app.
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  if (url.origin !== self.location.origin || e.request.mode !== 'navigate') return;
  if (url.pathname.startsWith('/dl/') || /\.[A-Za-z0-9]+$/.test(url.pathname)) return;
  e.respondWith(fetch('/index.html'));
});

const openApp = () => chrome.tabs.create({ url: '/index.html' });
chrome.action.onClicked.addListener(openApp);
chrome.runtime.onInstalled.addListener(d => { if (d.reason === 'install') openApp(); });
