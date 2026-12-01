import http from "node:http";
import net from "node:net";
import { WebSocketServer } from "ws";

const PORT = parseInt(process.env.PORT || "7860", 10);
const TOKEN = (process.env.TOKEN || "mtc2026secret").trim();
const PROXY_HOST = (process.env.PROXY_HOST || "").trim();
const PROXY_PORT = parseInt((process.env.PROXY_PORT || "0").trim(), 10);
const PROXY_USER = (process.env.PROXY_USER || "").trim();
const PROXY_PASS = (process.env.PROXY_PASS || "").trim();

function openProxyTunnel(targetHost, targetPort) {
  return new Promise((resolve, reject) => {
    const sock = net.connect({ host: PROXY_HOST, port: PROXY_PORT });
    sock.setNoDelay(true);
    sock.setTimeout(15000);

    const dest = targetHost.includes(":") ? `[${targetHost}]:${targetPort}` : `${targetHost}:${targetPort}`;
    let req = `CONNECT ${dest} HTTP/1.1\r\nHost: ${dest}\r\n`;
    if (PROXY_USER) {
      const auth = Buffer.from(`${PROXY_USER}:${PROXY_PASS}`).toString("base64");
      req += `Proxy-Authorization: Basic ${auth}\r\n`;
    }
    req += `Proxy-Connection: Keep-Alive\r\n\r\n`;

    let buf = Buffer.alloc(0);
    const onError = (err) => {
      sock.destroy();
      reject(err);
    };
    const onTimeout = () => onError(new Error("Proxy CONNECT timeout"));

    sock.once("error", onError);
    sock.once("timeout", onTimeout);
    sock.once("connect", () => sock.write(req));

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      const idx = buf.indexOf("\r\n\r\n");
      if (idx === -1) {
        if (buf.length > 8192) {
          sock.off("data", onData);
          onError(new Error("Proxy header too large"));
        }
        return;
      }
      sock.off("data", onData);
      sock.off("error", onError);
      sock.off("timeout", onTimeout);
      sock.setTimeout(0);

      const statusLine = buf.subarray(0, idx).toString("utf8").split("\r\n")[0] || "";
      if (!statusLine.includes(" 200")) {
        sock.destroy();
        reject(new Error(`Proxy rejected: ${statusLine}`));
        return;
      }
      const leftover = buf.subarray(idx + 4);
      resolve({ sock, leftover });
    };
    sock.on("data", onData);
  });
}

const server = http.createServer(async (req, res) => {
  const urlPath = (req.url || "/").split("?")[0];
  const host = (req.headers["x-forwarded-host"] || req.headers.host || "").toString().split(",")[0].trim();

  if (urlPath === `/${TOKEN}`) {
    res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    res.end(`mtc-cf://${TOKEN}@${host}:443#MTC-HF-Relay`);
    return;
  }

  if (urlPath === `/${TOKEN}/test`) {
    if (!PROXY_HOST || !PROXY_PORT) {
      res.writeHead(500, { "content-type": "text/plain" });
      res.end("ERROR: Missing PROXY_HOST or PROXY_PORT secrets");
      return;
    }
    try {
      const { sock, leftover } = await openProxyTunnel("ipv4.icanhazip.com", 80);
      sock.write("GET / HTTP/1.1\r\nHost: ipv4.icanhazip.com\r\nConnection: close\r\n\r\n");
      let out = leftover.toString("utf8");
      sock.on("data", (d) => { out += d.toString("utf8"); });
      sock.on("end", () => {
        res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
        res.end("PROXYPORTS TEST OK:\n" + out);
      });
      sock.on("error", (e) => {
        res.writeHead(502, { "content-type": "text/plain" });
        res.end("PROXYPORTS TEST FAILED: " + e.message);
      });
    } catch (e) {
      res.writeHead(502, { "content-type": "text/plain" });
      res.end("PROXYPORTS TEST FAILED: " + String(e));
    }
    return;
  }

  res.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
  res.end("MTC HF Relay Ready");
});

const wss = new WebSocketServer({ noServer: true });

server.on("upgrade", (req, socket, head) => {
  const reqToken = (req.headers["x-mtc-token"] || "").toString().trim();
  const targetHost = (req.headers["x-target-host"] || "").toString().trim();
  const targetPort = parseInt((req.headers["x-target-port"] || "0").toString().trim(), 10);

  if (reqToken !== TOKEN || !PROXY_HOST || !PROXY_PORT || !targetHost || !targetPort) {
    socket.write("HTTP/1.1 401 Unauthorized\r\n\r\n");
    socket.destroy();
    return;
  }

  wss.handleUpgrade(req, socket, head, (ws) => {
    let remote = null;
    let ready = false;
    let closed = false;
    const pending = [];

    const closeAll = () => {
      if (closed) return;
      closed = true;
      try { remote?.destroy(); } catch (_) {}
      try { ws.close(); } catch (_) {}
    };

    ws.on("message", (data) => {
      if (closed) return;
      const chunk = Buffer.isBuffer(data) ? data : Buffer.from(data);
      if (!ready) {
        pending.push(chunk);
      } else if (remote && !remote.destroyed) {
        remote.write(chunk);
      }
    });
    ws.on("close", closeAll);
    ws.on("error", closeAll);

    openProxyTunnel(targetHost, targetPort)
      .then(({ sock, leftover }) => {
        if (closed) {
          sock.destroy();
          return;
        }
        remote = sock;
        ready = true;

        for (const chunk of pending) {
          remote.write(chunk);
        }
        pending.length = 0;

        if (leftover.length > 0 && ws.readyState === 1) {
          ws.send(leftover);
        }

        remote.on("data", (d) => {
          if (!closed && ws.readyState === 1) ws.send(d);
        });
        remote.on("end", closeAll);
        remote.on("close", closeAll);
        remote.on("error", closeAll);
      })
      .catch(closeAll);
  });
});

server.listen(PORT, "0.0.0.0", () => {
  console.log(`MTC HF Relay listening on port ${PORT}`);
});
