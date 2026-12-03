# Simulation de chaîne de sécurité multi-couches (PUF, Cavité, Élément sécurisé)

Ce dépôt regroupe quatre modules Python destinés à simuler une chaîne logique de vérification d'intégrité et de réaction sur un assemblage modélisé :

- **`puf_insert.py`** : modèle capacitif d'un insert annulaire divisé en cellules (`6 × 24 = 144` cellules par défaut), avec dispersion stochastique paramétrée par graine (`seed`), détente axiale (`delta_um`), ouverture irréversible de contacts au-delà d'un seuil (`break_um`), quantification binaire avec *dither*, distance de Hamming et dérivation d'un condensat SHA-256.
- **`cavity_marker.py`** : modèle paramétré d'un marqueur en microcavité couplant un nombre d'émetteurs (`emitters`), un facteur de qualité (`Q`), un volume de mode (`volume`) et une microdéformation (`strain`), produisant une signature (`omega_ghz`, `q`, `g2_0`, `cooperativity`, `coupling_ghz`) comparée à une référence selon des tolérances relatives.
- **`secure_element.py`** : simulation logique d'un élément sécurisé (*Secure Element*) avec dérivation de `KEK` par `HMAC-SHA256`, masquage par flux XOR, rejet des *nonces* déjà vus, évaluation d'une cascade d'états (`cascade`) et effacement logique (`zeroized`) en cas d'écart au-delà du seuil de correction.
- **`security_orchestrator.py`** : orchestrateur unifié qui enrôle un assemblage (`enroll_assembly`), convertit les bits de `puf_insert` en octets (`bits_to_bytes`), évalue l'état combiné des couches (`evaluate_assembly_step`) sur plusieurs scénarios et exporte `rapport_security_orchestrator.json`.

## Limite de portée

Il s'agit d'une **simulation logicielle déterministe** conçue pour explorer des seuils, des distances de Hamming, des tolérances spectrales et la propagation d'état entre couches. Elle ne constitue ni une calibration matérielle expérimentale ni une implémentation cryptographique ou matérielle certifiée.

## Utilisation

Placer les quatre fichiers dans le même répertoire, puis exécuter le module souhaité :

```bash
python3 puf_insert.py
python3 cavity_marker.py
python3 secure_element.py
python3 security_orchestrator.py
