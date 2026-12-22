import { connect } from 'cloudflare:sockets';

const userID = '4a33dbd4-8377-401d-b4c4-a1f566d261ae';
const proxyIP = '104.16.132.229';

export default {
  async fetch(request) {
    try {
      const url = new URL(request.url);
      if (request.headers.get('Upgrade') === 'websocket') {
        return await handleWS(request);
      }
      if (url.pathname === '/' + userID) {
        const host = request.headers.get('Host');
        const ua = (request.headers.get('User-Agent') || '').toLowerCase();
        const isSub = url.searchParams.get('sub') === '1' ||
          ua.includes('happ') || ua.includes('clash') || ua.includes('mihomo') ||
          ua.includes('sing-box') || ua.includes('v2ray') || ua.includes('hiddify');

        if (isSub) {
          const link = 'vless://' + userID + '@' + proxyIP + ':443?encryption=none&security=tls&sni=' + host + '&type=ws&host=' + host + '&path=%2F%3Fed%3D2048#VPNavigator';
          return new Response(btoa(link), {
            headers: {
              'Content-Type': 'text/plain;charset=utf-8',
              'Profile-Title': 'base64:' + btoa('VPNavigator'),
              'Subscription-Userinfo': 'upload=0; download=0; total=0; expire=0'
            }
          });
        }
        return new Response(buildHTML(host), {
          headers: { 'Content-Type': 'text/html;charset=utf-8' }
        });
      }
      return new Response('Not Found', { status: 404 });
    } catch (e) {
      return new Response(String(e), { status: 500 });
    }
  }
};

async function handleWS(request) {
  const pair = new WebSocketPair();
  const client = pair[0];
  const ws = pair[1];
  ws.accept();
  let remote = null;
  const early = request.headers.get('sec-websocket-protocol') || '';

  const stream = new ReadableStream({
    start(ctrl) {
      ws.addEventListener('message', e => ctrl.enqueue(e.data));
      ws.addEventListener('close', () => ctrl.close());
      ws.addEventListener('error', e => ctrl.error(e));
      if (early) {
        try {
          const bin = atob(early.replace(/-/g, '+').replace(/_/g, '/'));
          ctrl.enqueue(Uint8Array.from(bin, c => c.charCodeAt(0)).buffer);
        } catch (e) {}
      }
    }
  });

  stream.pipeTo(new WritableStream({
    async write(chunk) {
      if (remote) {
        const w = remote.writable.getWriter();
        await w.write(chunk);
        w.releaseLock();
        return;
      }
      const h = parseVless(chunk);
      if (h.err) throw new Error(h.err);
      const respHead = new Uint8Array([h.ver, 0]);
      const payload = chunk.slice(h.idx);

      if (h.udp) {
        if (h.port !== 53) throw new Error('DNS only');
        handleDNS(ws, respHead, payload);
        return;
      }
      remote = await dialTCP(h.addr, h.port, payload, ws, respHead);
    }
  })).catch(() => {});

  return new Response(null, { status: 101, webSocket: client });
}

async function dialTCP(addr, port, data, ws, head) {
  let sock;
  try {
    sock = connect({ hostname: addr, port });
    const w = sock.writable.getWriter();
    await w.write(data);
    w.releaseLock();
  } catch (e) {
    sock = connect({ hostname: proxyIP, port });
    const w = sock.writable.getWriter();
    await w.write(data);
    w.releaseLock();
  }
  let first = true;
  sock.readable.pipeTo(new WritableStream({
    async write(chunk) {
      if (ws.readyState !== 1) return;
      if (first) {
        first = false;
        const out = new Uint8Array(head.length + chunk.byteLength);
        out.set(head, 0);
        out.set(new Uint8Array(chunk), head.length);
        ws.send(out);
      } else {
        ws.send(chunk);
      }
    }
  })).catch(() => {});
  return sock;
}

async function handleDNS(ws, head, data) {
  let first = true;
  for (let i = 0; i < data.byteLength;) {
    const len = new DataView(data.slice(i, i + 2).buffer).getUint16(0);
    const q = data.slice(i + 2, i + 2 + len);
    i += 2 + len;
    const r = await fetch('https://' + '1.1.1.1' + '/dns-query', {
      method: 'POST',
      headers: { 'content-type': 'application/dns-message' },
      body: q
    });
    const ans = await r.arrayBuffer();
    const sz = new Uint8Array([(ans.byteLength >> 8) & 255, ans.byteLength & 255]);
    if (ws.readyState === 1) {
      const part = new Uint8Array(ans);
      const out = first ? new Uint8Array([...head, ...sz, ...part]) : new Uint8Array([...sz, ...part]);
      first = false;
      ws.send(out);
    }
  }
}

function parseVless(buf) {
  if (buf.byteLength < 24) return { err: 'short' };
  const ver = new Uint8Array(buf.slice(0, 1))[0];
  const hex = Array.from(new Uint8Array(buf.slice(1, 17))).map(b => b.toString(16).padStart(2, '0')).join('');
  const uid = hex.slice(0,8) + '-' + hex.slice(8,12) + '-' + hex.slice(12,16) + '-' + hex.slice(16,20) + '-' + hex.slice(20);
  if (uid !== userID) return { err: 'uuid' };
  const opt = new Uint8Array(buf.slice(17, 18))[0];
  const cmd = new Uint8Array(buf.slice(18 + opt, 19 + opt))[0];
  const pIdx = 19 + opt;
  const port = new DataView(buf.slice(pIdx, pIdx + 2)).getUint16(0);
  const aType = new Uint8Array(buf.slice(pIdx + 2, pIdx + 3))[0];
  let idx = pIdx + 3;
  let addr = '';
  if (aType === 1) {
    addr = new Uint8Array(buf.slice(idx, idx + 4)).join('.');
    idx += 4;
  } else if (aType === 2) {
    const l = new Uint8Array(buf.slice(idx, idx + 1))[0];
    idx += 1;
    addr = new TextDecoder().decode(buf.slice(idx, idx + l));
    idx += l;
  } else if (aType === 3) {
    const dv = new DataView(buf.slice(idx, idx + 16));
    const v6 = [];
    for (let i = 0; i < 8; i++) v6.push(dv.getUint16(i * 2).toString(16));
    addr = v6.join(':');
    idx += 16;
  } else return { err: 'addr' };
  return { err: null, addr, port, idx, ver, udp: cmd === 2 };
}
function buildHTML(host) {
  return '<h1>OK</h1>';
}

