package actions

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gosnmp/gosnmp"
)

// snmp.get / snmp.walk with a v2c community or a v3 user (credential kinds snmp-community and
// snmp-v3). The target is resolved and checked against the policy, then queried by address.

func init() {
	register(Action{Name: "snmp.get", Version: 1, Run: runSNMPGet})
	register(Action{Name: "snmp.walk", Version: 1, Run: runSNMPWalk})
}

type snmpTarget struct {
	Target    string `json:"target"`
	Port      int    `json:"port"`
	TimeoutMs int    `json:"timeout_ms"`
}

// newSNMP is replaceable in tests (to point at a local fake agent).
var newSNMP = func(addr netip.Addr, port uint16, timeout time.Duration) *gosnmp.GoSNMP {
	return &gosnmp.GoSNMP{Target: addr.String(), Port: port, Timeout: timeout, Retries: 1, MaxOids: 60}
}

func snmpClient(ctx context.Context, target snmpTarget, env *Env) (*gosnmp.GoSNMP, error) {
	if target.Target == "" {
		return nil, errors.New("target is required")
	}
	addrs, err := env.Policy.Resolve(ctx, target.Target)
	if err != nil {
		return nil, err
	}
	port := clamp(target.Port, 1, 65535, 161)
	client := newSNMP(addrs[0], uint16(port), time.Duration(clamp(target.TimeoutMs, 100, 30000, 2000))*time.Millisecond)
	client.Context = ctx
	switch env.CredentialKind {
	case "snmp-community":
		client.Version = gosnmp.Version2c
		client.Community = credentialString(env, "community")
	case "snmp-v3":
		client.Version = gosnmp.Version3
		client.SecurityModel = gosnmp.UserSecurityModel
		security := &gosnmp.UsmSecurityParameters{UserName: credentialString(env, "user")}
		flags := gosnmp.NoAuthNoPriv
		if pass := credentialString(env, "auth_pass"); pass != "" {
			flags = gosnmp.AuthNoPriv
			security.AuthenticationPassphrase = pass
			security.AuthenticationProtocol = map[string]gosnmp.SnmpV3AuthProtocol{
				"MD5": gosnmp.MD5, "SHA": gosnmp.SHA, "SHA256": gosnmp.SHA256, "SHA512": gosnmp.SHA512,
			}[strings.ToUpper(credentialString(env, "auth_proto"))]
			if security.AuthenticationProtocol == 0 {
				security.AuthenticationProtocol = gosnmp.SHA
			}
			if priv := credentialString(env, "priv_pass"); priv != "" {
				flags = gosnmp.AuthPriv
				security.PrivacyPassphrase = priv
				security.PrivacyProtocol = map[string]gosnmp.SnmpV3PrivProtocol{
					"DES": gosnmp.DES, "AES": gosnmp.AES, "AES256": gosnmp.AES256,
				}[strings.ToUpper(credentialString(env, "priv_proto"))]
				if security.PrivacyProtocol == 0 {
					security.PrivacyProtocol = gosnmp.AES
				}
			}
		}
		client.MsgFlags = flags
		client.SecurityParameters = security
	default:
		return nil, errors.New("snmp needs an snmp-community or snmp-v3 credential")
	}
	if err := client.Connect(); err != nil {
		return nil, err
	}
	return client, nil
}

func validOID(oid string) bool {
	oid = strings.TrimPrefix(oid, ".")
	if oid == "" {
		return false
	}
	for _, part := range strings.Split(oid, ".") {
		if part == "" || strings.Trim(part, "0123456789") != "" {
			return false
		}
	}
	return true
}

// snmpValue renders a varbind for JSON: numbers as numbers, text as text, the rest as hex.
func snmpValue(pdu gosnmp.SnmpPDU) map[string]any {
	out := map[string]any{"oid": pdu.Name, "type": pdu.Type.String()}
	switch pdu.Type {
	case gosnmp.OctetString:
		data, _ := pdu.Value.([]byte)
		if utf8.Valid(data) {
			out["value"] = string(data)
		} else {
			out["value"] = hex.EncodeToString(data)
			out["encoding"] = "hex"
		}
	case gosnmp.ObjectIdentifier, gosnmp.IPAddress:
		out["value"] = fmt.Sprint(pdu.Value)
	case gosnmp.NoSuchObject, gosnmp.NoSuchInstance, gosnmp.EndOfMibView, gosnmp.Null:
		out["value"] = nil
	default:
		if number := gosnmp.ToBigInt(pdu.Value); number != nil {
			out["value"] = number.String()
			if number.IsInt64() {
				out["value"] = number.Int64()
			}
		} else {
			out["value"] = fmt.Sprint(pdu.Value)
		}
	}
	return out
}

func runSNMPGet(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	var params struct {
		snmpTarget
		OIDs []string `json:"oids"`
	}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if len(params.OIDs) == 0 || len(params.OIDs) > 64 {
		return nil, errors.New("oids: 1 to 64")
	}
	for _, oid := range params.OIDs {
		if !validOID(oid) {
			return nil, fmt.Errorf("invalid OID %q", oid)
		}
	}
	client, err := snmpClient(ctx, params.snmpTarget, env)
	if err != nil {
		return nil, err
	}
	defer client.Conn.Close()
	packet, err := client.Get(params.OIDs)
	if err != nil {
		return nil, err
	}
	for _, variable := range packet.Variables {
		env.Emit(snmpValue(variable))
	}
	return map[string]any{"values": len(packet.Variables)}, nil
}

func runSNMPWalk(ctx context.Context, raw json.RawMessage, env *Env) (map[string]any, error) {
	var params struct {
		snmpTarget
		RootOID string `json:"root_oid"`
		MaxRows int    `json:"max_rows"`
	}
	if err := decode(raw, &params); err != nil {
		return nil, err
	}
	if !validOID(params.RootOID) {
		return nil, fmt.Errorf("invalid root_oid %q", params.RootOID)
	}
	maxRows := clamp(params.MaxRows, 1, 10000, 1000)
	client, err := snmpClient(ctx, params.snmpTarget, env)
	if err != nil {
		return nil, err
	}
	defer client.Conn.Close()
	rows := 0
	errLimit := errors.New("row limit reached")
	walk := client.BulkWalk
	if client.Version == gosnmp.Version1 {
		walk = client.Walk
	}
	err = walk(params.RootOID, func(pdu gosnmp.SnmpPDU) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if rows >= maxRows {
			return errLimit
		}
		rows++
		env.Emit(snmpValue(pdu))
		return nil
	})
	truncated := errors.Is(err, errLimit)
	if err != nil && !truncated {
		return nil, err
	}
	return map[string]any{"rows": rows, "truncated": truncated}, nil
}

func netipFrom(ip net.IP) (netip.Addr, bool) {
	addr, ok := netip.AddrFromSlice(ip)
	return addr.Unmap(), ok
}
