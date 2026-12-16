import assert from "node:assert/strict";
import { test } from "node:test";
import { parseDockerPs } from "../src/docker.js";
import { exposureOf, parseLsof, parseNetstatWindows, parseProcNetTcp, parseTasklist } from "../src/ports.js";

test("parses /proc/net/tcp and tcp6", () => {
  const v4 = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 12345 1 0000000000000000 100 0 0 10 0
   1: 00000000:18EB 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 22222 1 0000000000000000 100 0 0 10 0
   2: 0100007F:9C40 0100007F:1F90 01 00000000:00000000 00:00000000 00000000  1000        0 33333 1 0000000000000000 100 0 0 10 0`;
  const r = parseProcNetTcp(v4, 4);
  assert.deepEqual(
    r.map((x) => [x.address, x.port, x.inode]),
    [
      ["127.0.0.1", 8080, "12345"],
      ["0.0.0.0", 6379, "22222"],
    ],
  );
  const v6 = `  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:1538 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 44444 1
   1: 00000000000000000000000001000000:0CEA 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 55555 1`;
  assert.deepEqual(
    parseProcNetTcp(v6, 6).map((x) => [x.address, x.port]),
    [
      ["::", 5432],
      ["::1", 3306],
    ],
  );
});

test("parses lsof output", () => {
  const out = `COMMAND   PID USER   FD   TYPE             DEVICE SIZE/OFF NODE NAME
redis-ser 812 me    6u  IPv4 0x1234      0t0  TCP 127.0.0.1:6379 (LISTEN)
node      901 me   23u  IPv6 0x5678      0t0  TCP *:3000 (LISTEN)
postgres  77  me    7u  IPv6 0x9abc      0t0  TCP [::1]:5432 (LISTEN)`;
  assert.deepEqual(
    parseLsof(out).map((p) => [p.process, p.address, p.port, p.pid]),
    [
      ["redis-ser", "127.0.0.1", 6379, 812],
      ["node", "::", 3000, 901],
      ["postgres", "::1", 5432, 77],
    ],
  );
});

test("parses Windows netstat and tasklist", () => {
  const out = `\r\nActive Connections\r\n\r\n  Proto  Local Address          Foreign Address        State           PID\r\n  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1044\r\n  TCP    127.0.0.1:9229         0.0.0.0:0              LISTENING       5120\r\n  TCP    [::]:445               [::]:0                 LISTENING       4\r\n  TCP    192.168.1.5:52000      1.2.3.4:443            ESTABLISHED     900\r\n`;
  assert.deepEqual(
    parseNetstatWindows(out).map((p) => [p.address, p.port, p.pid]),
    [
      ["0.0.0.0", 3389, 1044],
      ["127.0.0.1", 9229, 5120],
      ["::", 445, 4],
    ],
  );
  const names = parseTasklist('"svchost.exe","1044","Services","0","12,000 K"\r\n"node.exe","5120","Console","1","50,000 K"');
  assert.equal(names.get(5120), "node.exe");
});

test("exposure", () => {
  assert.equal(exposureOf("127.0.0.1"), "local");
  assert.equal(exposureOf("::1"), "local");
  assert.equal(exposureOf("0.0.0.0"), "network");
  assert.equal(exposureOf("::"), "network");
  assert.equal(exposureOf("192.168.1.10"), "network");
});

test("parses docker ps ports", () => {
  const out = [
    JSON.stringify({ Names: "db", Image: "postgres:16", Ports: "0.0.0.0:5432->5432/tcp, :::5432->5432/tcp" }),
    JSON.stringify({ Names: "cache", Image: "redis", Ports: "127.0.0.1:6379->6379/tcp" }),
    JSON.stringify({ Names: "web", Image: "nginx", Ports: "80/tcp" }),
  ].join("\n");
  assert.deepEqual(
    parseDockerPs(out).map((p) => [p.container, p.hostIp, p.hostPort]),
    [
      ["db", "0.0.0.0", 5432],
      ["db", "::", 5432],
      ["cache", "127.0.0.1", 6379],
    ],
  );
});
