//go:build linux

package keychain

import (
	"context"
	"os"
	"strconv"
	"strings"
	"time"

	dbus "github.com/godbus/dbus/v5"
	ss "github.com/zalando/go-keyring/secret_service"
)

const (
	secretsName = "org.freedesktop.secrets"
	// The collections go-keyring reads (GetLoginCollection): login, else the
	// default alias.
	loginCollection   = dbus.ObjectPath("/org/freedesktop/secrets/collection/login")
	defaultCollection = dbus.ObjectPath("/org/freedesktop/secrets/aliases/default")
	// locateTimeout bounds doctor's questions to the session bus.
	locateTimeout = 3 * time.Second
)

func init() {
	setEntry = secretServiceSet
	locateEntry = secretServiceLocate
}

// secretServiceSet is go-keyring's Secret Service Set (keyring_unix.go,
// v0.2.8) with our label: the same collection (login, else the default
// alias), the same attributes {username, service} and replace=true, so
// keyring.Get and keyring.Delete find the entry and a previous entry for the
// same account is replaced, label included.
func secretServiceSet(service, user, pass, label string) error {
	svc, err := ss.NewSecretService()
	if err != nil {
		return err
	}
	session, err := svc.OpenSession()
	if err != nil {
		return err
	}
	defer svc.Close(session)
	collection := svc.GetLoginCollection()
	if err := svc.Unlock(collection.Path()); err != nil {
		return err
	}
	attrs := map[string]string{"username": user, "service": service}
	return svc.CreateItem(collection, label, attrs, ss.NewSecret(session.Path(), pass))
}

// secretServiceLocate asks the session bus which program provides the Secret
// Service, and which collection and item hold {service, user}, searching the
// collection go-keyring reads (login, else the default alias). It reads
// labels only: no secret, no unlock, so no prompt. Any failure is a fixed
// phrase.
func secretServiceLocate(service, user string) string {
	ctx, cancel := context.WithTimeout(context.Background(), locateTimeout)
	defer cancel()
	conn, err := dbus.SessionBus()
	if err != nil {
		return string(ModeSecretSvc) + ": no D-Bus session bus reachable"
	}
	var owner string
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetNameOwner", 0, secretsName).Store(&owner); err != nil {
		return string(ModeSecretSvc) + ": no program provides it on the session bus"
	}
	comm := ownerComm(ctx, conn, owner)

	attrs := map[string]string{"username": user, "service": service}
	var items []dbus.ObjectPath
	searched := false
	for _, c := range []dbus.ObjectPath{loginCollection, defaultCollection} {
		if err := conn.Object(secretsName, c).
			CallWithContext(ctx, "org.freedesktop.Secret.Collection.SearchItems", 0, attrs).
			Store(&items); err == nil {
			searched = true
			break
		}
	}
	if !searched || len(items) == 0 {
		return describeSecretService(comm, "", "", service, user, !searched)
	}
	item := items[0]
	itemLabel := objectLabel(ctx, conn, item, "org.freedesktop.Secret.Item")
	if itemLabel == "" {
		itemLabel = string(item)
	}
	var collection string
	if i := strings.LastIndexByte(string(item), '/'); i > 0 {
		collection = objectLabel(ctx, conn, item[:i], "org.freedesktop.Secret.Collection")
	}
	return describeSecretService(comm, collection, itemLabel, service, user, false)
}

// ownerComm is the process name of the bus connection owner, "" when the bus
// or /proc does not say.
func ownerComm(ctx context.Context, conn *dbus.Conn, owner string) string {
	var pid uint32
	if err := conn.BusObject().CallWithContext(ctx, "org.freedesktop.DBus.GetConnectionUnixProcessID", 0, owner).Store(&pid); err != nil || pid == 0 {
		return ""
	}
	b, err := os.ReadFile("/proc/" + strconv.FormatUint(uint64(pid), 10) + "/comm")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// objectLabel reads the Label property of a Secret Service object, "" when it
// cannot be read.
func objectLabel(ctx context.Context, conn *dbus.Conn, path dbus.ObjectPath, iface string) string {
	var v dbus.Variant
	if err := conn.Object(secretsName, path).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0, iface, "Label").Store(&v); err != nil {
		return ""
	}
	s, _ := v.Value().(string)
	return s
}
