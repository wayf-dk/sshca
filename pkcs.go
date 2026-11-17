package sshca

import (
	"fmt"
	"io"
	"log"

	"github.com/miekg/pkcs11"
	"golang.org/x/crypto/ssh"
)

const (
	CKM_EDDSA = 0x80000c03 // Thales kryptoki - not in pkcs11 yet
    //CKM_EDDSA = 0x1057 // softHSM
)

var (
	p             *pkcs11.Ctx
	tokenMap      = map[string]uint{}
	sessions      chan pkcs11.SessionHandle
	pkcs11MechMap = map[string]uint{
		"ssh-ed25519": CKM_EDDSA,
		"ssh-rsa":     pkcs11.CKM_SHA256_RSA_PKCS,
	}
)

// Signer
type hsmSigner struct {
	priv pkcs11.ObjectHandle
	pub  ssh.PublicKey
}

func InitPKCS11(pin string) {
	sessions = make(chan pkcs11.SessionHandle, Config.NoOfSessions)
	p = pkcs11.New(Config.Cryptokilib)
	if p == nil {
		log.Fatal("No cryptoki lib available")
	}
	fmt.Println("pkcs11.New")
	e := p.Initialize()
	if e != nil {
		log.Fatalf("pkcs11 Initialize failed %s", e.Error())
	}
	fmt.Println("pkcs11.Initialize")

	slotlist, e := p.GetSlotList(true)
	if e != nil {
		log.Fatalf("slots %s\n", e.Error())
	}

	for _, slot := range slotlist {
		tokeninfo, _ := p.GetTokenInfo(slot)
		tokenMap[tokeninfo.Label] = slot
	}

	fmt.Println("pkcs11.slotlist", tokenMap)

	for i := 0; i < Config.NoOfSessions; i++ {
		session, e := p.OpenSession(tokenMap[Config.Slot], pkcs11.CKF_SERIAL_SESSION)

		if e != nil {
			log.Fatalf("Failed to open session: %s\n", e.Error())
		}
		fmt.Println("session", session, e)
		e = p.Login(session, pkcs11.CKU_USER, pin)
		if e != nil {
			log.Printf("Failed to login to session: %s\n", e.Error())
		}
		fmt.Println("login", sessions, e)
		sessions <- session
	}
	fmt.Println("pkcs11.end of init")
}

func findPrivatekey(label string) (pkcs11.ObjectHandle, error) {
	if len(sessions) == 0 {
		return 0, fmt.Errorf("no HSM sessions available - HSM keys can't be used")
	}
	session := <-sessions
	defer func() { sessions <- session }()
	template := []*pkcs11.Attribute{pkcs11.NewAttribute(pkcs11.CKA_LABEL, label), pkcs11.NewAttribute(pkcs11.CKA_CLASS, pkcs11.CKO_PRIVATE_KEY)}
	if err := p.FindObjectsInit(session, template); err != nil {
		return 0, err
	}
	objs, _, err := p.FindObjects(session, 2)
	if err != nil {
		return 0, err
	}
	if err = p.FindObjectsFinal(session); err != nil {
		return 0, err
	}
	if len(objs) != 1 {
		return 0, fmt.Errorf("did not find one (and only one) key with label '%s'", label)
	}
	return objs[0], nil
}

func (signer hsmSigner) Sign(rand io.Reader, digest []byte) (signature *ssh.Signature, err error) {
	session := <-sessions
	defer func() { sessions <- session }()
	format := signer.PublicKey().Type()
	mech, ok := pkcs11MechMap[format]
	if !ok {
		return nil, fmt.Errorf("hsm: unsupported key type %s", format)
	}
	// Return errors rather than log.Fatal: one transient HSM failure should
	// fail one signing request, not the whole service.
	if err = p.SignInit(session, []*pkcs11.Mechanism{pkcs11.NewMechanism(mech, nil)}, signer.priv); err != nil {
		log.Printf("hsm: SignInit failed: %s", err)
		return nil, fmt.Errorf("hsm: SignInit: %w", err)
	}
	sig, err := p.Sign(session, digest)
	if err != nil {
		log.Printf("hsm: Sign failed: %s", err)
		return nil, fmt.Errorf("hsm: Sign: %w", err)
	}
	return &ssh.Signature{
		Format: format,
		Blob:   sig,
	}, err
}

func (signer hsmSigner) PublicKey() ssh.PublicKey {
	return signer.pub
}
