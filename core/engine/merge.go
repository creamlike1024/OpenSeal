package engine

import (
	"bytes"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
	openpgp "github.com/ProtonMail/go-crypto/openpgp/v2"
)

// sigBytes identifies a signature by its serialization.
func sigBytes(s *packet.Signature) string {
	var b bytes.Buffer
	if err := s.Serialize(&b); err != nil {
		return ""
	}
	return b.String()
}

// addSigs appends to dst the signatures of src it lacks; it reports
// whether it added any.
func addSigs(dst *[]*packet.VerifiableSignature, src []*packet.VerifiableSignature) bool {
	have := map[string]bool{}
	for _, s := range *dst {
		have[sigBytes(s.Packet)] = true
	}
	added := false
	for _, s := range src {
		k := sigBytes(s.Packet)
		if k == "" || have[k] {
			continue
		}
		have[k] = true
		*dst = append(*dst, packet.NewVerifiableSig(s.Packet))
		added = true
	}
	return added
}

// mergeEntity adds to dst what src, a copy of the same key, has that it
// lacks: user IDs, subkeys and every kind of signature (new
// self-signatures, revocations, certifications). Secret parts of dst are
// kept; a secret subkey of src fills a public-only one of dst. It reports
// whether dst changed.
func mergeEntity(dst, src *openpgp.Entity) bool {
	changed := addSigs(&dst.Revocations, src.Revocations)
	changed = addSigs(&dst.DirectSignatures, src.DirectSignatures) || changed
	if dst.PrivateKey == nil && src.PrivateKey != nil {
		dst.PrivateKey = src.PrivateKey
		changed = true
	}
	for name, sid := range src.Identities {
		did, ok := dst.Identities[name]
		if !ok {
			id := *sid
			id.Primary = dst
			id.SelfCertifications = nil
			id.OtherCertifications = nil
			id.Revocations = nil
			addSigs(&id.SelfCertifications, sid.SelfCertifications)
			addSigs(&id.OtherCertifications, sid.OtherCertifications)
			addSigs(&id.Revocations, sid.Revocations)
			dst.Identities[name] = &id
			changed = true
			continue
		}
		changed = addSigs(&did.SelfCertifications, sid.SelfCertifications) || changed
		changed = addSigs(&did.OtherCertifications, sid.OtherCertifications) || changed
		changed = addSigs(&did.Revocations, sid.Revocations) || changed
	}
	for i := range src.Subkeys {
		ss := &src.Subkeys[i]
		found := false
		for j := range dst.Subkeys {
			ds := &dst.Subkeys[j]
			if !bytes.Equal(ds.PublicKey.Fingerprint, ss.PublicKey.Fingerprint) {
				continue
			}
			found = true
			changed = addSigs(&ds.Bindings, ss.Bindings) || changed
			changed = addSigs(&ds.Revocations, ss.Revocations) || changed
			if ds.PrivateKey == nil && ss.PrivateKey != nil {
				ds.PrivateKey = ss.PrivateKey
				changed = true
			}
		}
		if !found {
			sub := openpgp.Subkey{Primary: dst, PublicKey: ss.PublicKey, PrivateKey: ss.PrivateKey}
			addSigs(&sub.Bindings, ss.Bindings)
			addSigs(&sub.Revocations, ss.Revocations)
			dst.Subkeys = append(dst.Subkeys, sub)
			changed = true
		}
	}
	return changed
}
