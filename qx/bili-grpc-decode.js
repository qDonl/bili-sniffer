/**
 * bili-sniffer 解码模块 — gRPC/protobuf 响应解码脚本
 * 兼容 Quantumult X 与 Loon 两个运行时(由 qx/bili-sniffer.conf 与
 * loon/bili-sniffer.plugin 分别引用同一份脚本):
 *
 * - QX:  script-response-body;$response.body 为 Latin-1 字符串,toBytes 无损恢复
 * - Loon: [Script] response ... requires_body=true, binary_body_mode=true,
 *         $response.body 直接是 Uint8Array
 * - 通知: Loon $notification.post / QX $notify 自动适配
 * - gzip 压缩帧: Loon Build 988+ 用 $utils.ungzip 原生解压;QX 需自行内嵌 inflate
 *
 * 处理 grpc.biliapi.net 的 gRPC 帧流(HTTP/2 + 5 字节帧头 + protobuf),
 * 解码为 JSON 后通过 console.log 与系统通知输出。
 *
 * MODE = "log"    : 原样放行响应,不破坏 App(默认,推荐)
 * MODE = "rewrite": 把解码 JSON 重写进响应体,可在流量日志直接查看;
 *                   注意:App 收到的响应被改写,gRPC 客户端解析会失败,仅临时观察用!
 *
 * schema 来源: github.com/rinnein/bilibili-API-collect grpc_api 目录
 * (bilibili/app/playurl/v1/playurl.proto 等,已核对字段号)
 */
var MODE = "log";

var HAS_BIGINT = typeof BigInt === "function";
var MAX_BODY = 512 * 1024; // 超过 512KB 的响应跳过,避免脚本卡顿

/* ---------------- 字节工具 ---------------- */

function toBytes(body) {
  if (body && typeof body === "object" && typeof body.length === "number" && typeof body.byteLength === "number") {
    // Loon binary_body_mode=true:已是字节视图(Uint8Array),原样返回
    return new Uint8Array(body.buffer, body.byteOffset, body.length);
  }
  if (typeof body !== "string") {
    throw new Error("无法识别的响应体类型: " + typeof body);
  }
  var buf = new Uint8Array(body.length);
  for (var i = 0; i < body.length; i++) {
    var c = body.charCodeAt(i);
    if (c > 0xff) {
      throw new Error("响应体不是 Latin-1 透传(码点 " + c + "),QX 已将二进制按 UTF-8 解码导致损坏;请改用 Loon binary_body_mode 或 mitmproxy 采集");
    }
    buf[i] = c;
  }
  return buf;
}

function hex(u8) {
  var s = "";
  for (var i = 0; i < u8.length; i++) s += (u8[i] < 16 ? "0" : "") + u8[i].toString(16);
  return s;
}

/* ---------------- varint / wire format ---------------- */

function readVarint(buf, off) {
  var result = HAS_BIGINT ? 0n : 0;
  var shift = 0;
  var b;
  do {
    if (off >= buf.length) throw new Error("varint 越界");
    b = buf[off++];
    if (HAS_BIGINT) result += BigInt(b & 0x7f) << BigInt(shift);
    else result += (b & 0x7f) * Math.pow(2, shift); // 无 BigInt 环境会丢 2^53 以上精度
    shift += 7;
  } while (b & 0x80);
  return [result, off];
}

function utf8Decode(u8) {
  var out = "", i = 0, c;
  while (i < u8.length) {
    c = u8[i++];
    if (c < 0x80) out += String.fromCharCode(c);
    else if (c < 0xc0) throw new Error("非法 UTF-8 续字节");
    else if (c < 0xe0) {
      if (i >= u8.length) throw new Error("UTF-8 截断");
      out += String.fromCharCode(((c & 0x1f) << 6) | (u8[i++] & 0x3f));
    } else if (c < 0xf0) {
      if (i + 1 >= u8.length) throw new Error("UTF-8 截断");
      out += String.fromCharCode(((c & 0x0f) << 12) | ((u8[i++] & 0x3f) << 6) | (u8[i++] & 0x3f));
    } else {
      if (i + 2 >= u8.length) throw new Error("UTF-8 截断");
      var cp = ((c & 0x07) << 18) | ((u8[i++] & 0x3f) << 12) | ((u8[i++] & 0x3f) << 6) | (u8[i++] & 0x3f);
      var v = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (v >> 10), 0xdc00 + (v & 0x3ff));
    }
  }
  return out;
}

function isPrintableText(s) {
  if (s.length === 0) return false;
  for (var i = 0; i < s.length; i++) {
    var c = s.charCodeAt(i);
    if (c < 0x20 && c !== 0x09 && c !== 0x0a && c !== 0x0d) return false;
    if (c === 0x7f) return false;
  }
  return true;
}

function decodeFields(buf) {
  var fields = {};
  var off = 0;
  while (off < buf.length) {
    var r, tag, wire;
    try {
      r = readVarint(buf, off);
      tag = r[0]; off = r[1];
    } catch (e) { break; }
    var fieldNo = HAS_BIGINT ? Number(tag >> 3n) : Math.floor(tag / 8);
    wire = HAS_BIGINT ? Number(tag & 7n) : tag % 8;
    var value = null;
    var stop = false;
    try {
      if (wire === 0) {
        r = readVarint(buf, off);
        value = { type: "varint", value: r[0] };
        off = r[1];
      } else if (wire === 1) {
        if (off + 8 > buf.length) throw new Error("fixed64 越界");
        value = { type: "fixed64", value: hex(buf.slice(off, off + 8)) };
        off += 8;
      } else if (wire === 5) {
        if (off + 4 > buf.length) throw new Error("fixed32 越界");
        value = { type: "fixed32", value: (buf[off] | (buf[off + 1] << 8) | (buf[off + 2] << 16) | (buf[off + 3] << 24)) >>> 0 };
        off += 4;
      } else if (wire === 2) {
        r = readVarint(buf, off);
        off = r[1];
        var len = Number(r[0]);
        if (off + len > buf.length) throw new Error("length-delimited 越界: " + len);
        value = guessDelimited(buf.slice(off, off + len));
        off += len;
      } else {
        value = { type: "unknown_wire", value: wire };
        stop = true; // wire 3/4 是废弃的 group,停止解析本条消息
      }
    } catch (e) {
      value = { type: "error", value: e.message };
      stop = true;
    }
    (fields[fieldNo] = fields[fieldNo] || []).push(value);
    if (stop) break;
  }
  return fields;
}

function tryDecodeNested(payload) {
  if (payload.length === 0) return {};
  try {
    var fields = decodeFields(payload);
    var ok = false;
    for (var k in fields) {
      var arr = fields[k];
      for (var i = 0; i < arr.length; i++) {
        var t = arr[i].type;
        if (t === "error" || t === "unknown_wire") return null;
        ok = true;
      }
    }
    return ok ? fields : null;
  } catch (e) { return null; }
}

function tryPackedVarints(payload) {
  if (payload.length === 0) return null;
  var vals = [], off = 0;
  try {
    while (off < payload.length) {
      var r = readVarint(payload, off);
      vals.push(r[0]);
      off = r[1];
    }
    return vals.length > 0 ? vals : null;
  } catch (e) { return null; }
}

// 无 schema 时的启发式判别:嵌套 message > 可打印字符串 > packed varint > 原始字节
function guessDelimited(payload) {
  var nested = tryDecodeNested(payload);
  if (nested) return { type: "message", value: nested };
  try {
    var s = utf8Decode(payload);
    if (isPrintableText(s) && s.indexOf("\u0000") === -1) return { type: "string", value: s };
  } catch (e) {}
  var packed = tryPackedVarints(payload);
  if (packed) return { type: "packed_varint", value: packed };
  return { type: "bytes", value: hex(payload.slice(0, 64)) + (payload.length > 64 ? "…(" + payload.length + "B)" : "") };
}

/* ---------------- gRPC 帧流 ---------------- */

// gzip 压缩帧解压:Loon Build 988+ 有原生 $utils.ungzip;QX 无此 API
function inflateFrame(payload) {
  if (typeof $utils !== "undefined" && $utils && typeof $utils.ungzip === "function") {
    return new Uint8Array($utils.ungzip(payload));
  }
  throw new Error("存在 gzip 压缩帧:当前运行环境无 $utils.ungzip(Loon Build 988+ 原生支持;QX 需内嵌纯 JS inflate 并在此解压)");
}

function parseGrpcFrames(buf) {
  if (buf.length < 5) throw new Error("响应体太短,不是 gRPC 帧流");
  var frames = [], off = 0;
  while (off + 5 <= buf.length) {
    var flag = buf[off];
    var len = ((buf[off + 1] << 24) | (buf[off + 2] << 16) | (buf[off + 3] << 8) | buf[off + 4]) >>> 0;
    if (flag !== 0 && flag !== 1) throw new Error("首字节 " + flag + " 不是压缩标志,响应可能不是 gRPC 帧流(或 QX 以 base64 透传)");
    if (len > buf.length - off - 5) throw new Error("帧长度 " + len + " 超出剩余字节,帧流不完整");
    var payload = buf.slice(off + 5, off + 5 + len);
    frames.push(flag === 1 ? inflateFrame(payload) : payload);
    off += 5 + len;
  }
  if (frames.length === 0) throw new Error("未解析出任何帧");
  return frames;
}

/* ---------------- schema 映射 ---------------- */

// 格式: { 字段号: ["字段名", 嵌套消息类型名或 null, 是否 repeated] }
// 类型名在 TYPES 中查找;新增接口时从 rinnein fork 对应 *.proto 抄录即可。
var TYPES = {
  "PlayViewReply": {
    1: ["video_info", "VideoInfo", false], 2: ["play_conf", "PlayAbilityConf", false],
    3: ["upgrade_limit", "UpgradeLimit", false], 4: ["chronos", "Chronos", false],
    5: ["play_arc", "PlayArcConf", false], 6: ["event", "Event", false],
    7: ["ab", "AB", false], 8: ["play_limit", "PlayLimit", false]
  },
  "PlayURLReply": {
    1: ["quality", null, false], 2: ["format", null, false], 3: ["timelength", null, false],
    4: ["video_codecid", null, false], 5: ["fnver", null, false], 6: ["fnval", null, false],
    7: ["video_project", null, false], 8: ["durl", "ResponseUrl", true],
    9: ["dash", "ResponseDash", false], 10: ["no_rexcode", null, false]
  },
  "VideoInfo": {
    1: ["quality", null, false], 2: ["format", null, false], 3: ["timelength", null, false],
    4: ["video_codecid", null, false], 5: ["stream_list", "Stream", true],
    6: ["dash_audio", "DashItem", true], 7: ["dolby", "DolbyItem", false],
    8: ["volume", "VolumeInfo", false], 9: ["loss_less_item", "LossLessItem", false]
  },
  "Stream": {
    1: ["stream_info", "StreamInfo", false], 2: ["dash_video", "DashVideo", false],
    3: ["segment_video", "SegmentVideo", false]
  },
  "StreamInfo": {
    1: ["quality", null, false], 2: ["format", null, false], 3: ["description", null, false],
    4: ["err_code", null, false], 5: ["limit", "StreamLimit", false],
    6: ["need_vip", null, false], 7: ["need_login", null, false],
    8: ["intact", null, false], 9: ["no_rexcode", null, false],
    10: ["attribute", null, false], 11: ["new_description", null, false]
  },
  "DashItem": {
    1: ["id", null, false], 2: ["baseUrl", null, false], 3: ["backup_url", null, true],
    4: ["bandwidth", null, false], 5: ["codecid", null, false], 6: ["md5", null, false],
    7: ["size", null, false], 8: ["frame_rate", null, false], 9: ["widevine_pssh", null, false]
  },
  "ResponseDash": { 1: ["video", "DashItem", true], 2: ["audio", "DashItem", true] },
  "SegmentVideo": { 1: ["segment", "ResponseUrl", true] },
  "ResponseUrl": {
    1: ["order", null, false], 2: ["length", null, false], 3: ["size", null, false],
    4: ["url", null, false], 5: ["backup_url", null, true], 6: ["md5", null, false]
  }
};

// gRPC 路径(gRPC URL 路径 = /包名.服务名/方法名)-> 顶层响应消息类型
var ROUTES = [
  { match: /\/bilibili\.app\.playurl\.v1\.PlayURL\/PlayView$/, type: "PlayViewReply" },
  { match: /\/bilibili\.app\.playurl\.v1\.PlayURL\/PlayURL$/, type: "PlayURLReply" }
];

function findRouteType(url) {
  for (var i = 0; i < ROUTES.length; i++) if (ROUTES[i].match.test(url)) return ROUTES[i].type;
  return null;
}

function bigintToNumOrStr(v) {
  if (!HAS_BIGINT || typeof v !== "bigint") return v;
  if (v <= BigInt(Number.MAX_SAFE_INTEGER) && v >= -BigInt(Number.MAX_SAFE_INTEGER)) return Number(v);
  return v.toString();
}

function unwrap(v) {
  if (!v) return v;
  var t = v.type;
  if (t === "varint") return bigintToNumOrStr(v.value);
  if (t === "packed_varint") {
    var arr = [];
    for (var i = 0; i < v.value.length; i++) arr.push(bigintToNumOrStr(v.value[i]));
    return arr;
  }
  return v.value; // string / bytes hex / fixed32 / fixed64 hex / error 文本
}

function objectize(fields, schema, depth) {
  if (depth > 6) return fields;
  var out = {};
  for (var k in fields) {
    var entry = schema ? schema[k] : null;
    var name = entry ? entry[0] : "field_" + k;
    var vals = fields[k];
    var nestedType = entry && entry[1] ? TYPES[entry[1]] : null;
    var mapped = [];
    for (var i = 0; i < vals.length; i++) {
      if (vals[i].type === "message") mapped.push(objectize(vals[i].value, nestedType, depth + 1));
      else mapped.push(unwrap(vals[i]));
    }
    var isRepeated = entry ? entry[2] === true : false;
    out[name] = isRepeated || mapped.length > 1 ? mapped : mapped[0];
  }
  return out;
}

/* ---------------- 输出与入口 ---------------- */

function toJSON(v) {
  return JSON.stringify(v, function (k, x) { return typeof x === "bigint" ? x.toString() : x; }, 2);
}

function notify(title, subtitle, content) {
  try {
    if (typeof $notification !== "undefined" && $notification && typeof $notification.post === "function") {
      $notification.post(title, subtitle, content); // Loon
      return;
    }
    if (typeof $notify === "function") $notify(title, subtitle, content); // QX
  } catch (e) {
    console.log("[bili-sniffer] 通知失败: " + e.message);
  }
}

function decodeBody(bytes) {
  try {
    return parseGrpcFrames(bytes);
  } catch (e) {
    // 非帧格式兜底:整个 body 当单条 protobuf(如 REST 接口返回的 protobuf)
    return [bytes];
  }
}

function main() {
  if (typeof $response === "undefined" || !$response || !$response.body) { $done({}); return; }
  var bytes = toBytes($response.body);
  if (bytes.length > MAX_BODY) {
    console.log("[bili-sniffer] 跳过超大响应 " + bytes.length + "B: " + $request.url);
    $done({});
    return;
  }
  var url = $request ? $request.url : "";
  var routeType = findRouteType(url);
  var schema = routeType ? TYPES[routeType] : null;
  var frames = decodeBody(bytes);
  var out = [];
  for (var i = 0; i < frames.length; i++) {
    out.push(objectize(decodeFields(frames[i]), schema, 0));
  }
  var text = toJSON(out);
  console.log("[bili-sniffer] " + url + (routeType ? " (" + routeType + ")" : "") + "\n" + text);
  notify("bili-sniffer", url.replace(/^https:\/\/grpc\.biliapi\.net\//, ""), text.slice(0, 280));
  $done(MODE === "rewrite" ? { body: text } : {});
}

if (typeof $response !== "undefined" && $response && $response.body) {
  try {
    main();
  } catch (e) {
    console.log("[bili-sniffer] 解码失败: " + e.message);
    $done({});
  }
}
