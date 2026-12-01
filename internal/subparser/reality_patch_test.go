package subparser

import (
	"testing"
)

// 验证 sing-box reality 节点解析后 URI 保留 pbk/sid
const singboxRealitySample = `{
  "outbounds": [
    {
      "type": "vless",
      "tag": "test-reality-node",
      "server": "crgwntjqdnlmyxnlggbrdnlm.example.com",
      "server_port": 443,
      "uuid": "35c3cf92-cc10-4da3-8669-21e4862dc3b6",
      "packet_encoding": "xudp",
      "flow": "xtls-rprx-vision",
      "tls": {
        "enabled": true,
        "insecure": false,
        "utls": { "enabled": true, "fingerprint": "ios" },
        "server_name": "fastcdn.hoyoverse.com",
        "reality": {
          "enabled": true,
          "public_key": "7ZoIIHoMoH_hhPIOQcHC9hwYc7S_m5caK-rpDXmhY2g",
          "short_id": "d0dc35bffc929a"
        }
      }
    }
  ]
}`

func TestSingboxRealityPreserved(t *testing.T) {
	nodes, err := parseSingboxJSON(singboxRealitySample, "sub-test", "sub_main")
	if err != nil {
		t.Fatalf("parse error: %v", err)
	}
	if len(nodes) != 1 {
		t.Fatalf("want 1 node, got %d", len(nodes))
	}
	uri := nodes[0].URI
	t.Logf("parsed URI = %s", uri)

	if !contains(uri, "security=reality") {
		t.Fatalf("reality security missing in URI: %s", uri)
	}
	if !contains(uri, "pbk=7ZoIIHoMoH_hhPIOQcHC9hwYc7S_m5caK-rpDXmhY2g") {
		t.Fatalf("pbk missing in URI: %s", uri)
	}
	if !contains(uri, "sid=d0dc35bffc929a") {
		t.Fatalf("sid missing in URI: %s", uri)
	}
	if !contains(uri, "sni=fastcdn.hoyoverse.com") {
		t.Fatalf("sni missing in URI: %s", uri)
	}
	if !contains(uri, "flow=xtls-rprx-vision") {
		t.Fatalf("flow missing in URI: %s", uri)
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
