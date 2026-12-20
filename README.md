<div align="center">

<img src="docs/icone.png" width="112" alt="Icône de Voile">

# Voile

**La messagerie de groupe sans compte, sans e-mail et sans serveur central.**

Salons, messages privés, appels et partage d'écran, chiffrés de bout en bout.

![macOS 11+](https://img.shields.io/badge/macOS-11%2B-1E1F22)
![Rust](https://img.shields.io/badge/Rust-2021-6A5AE0)
![Chiffrement hybride post-quantique](https://img.shields.io/badge/chiffrement-hybride%20post--quantique-23A55A)
![Statut expérimental](https://img.shields.io/badge/statut-exp%C3%A9rimental-F0B232)

[Aperçu](#aperçu) · [Fonctions](#fonctions) · [Démarrer](#démarrer) · [Comment ça marche](#comment-ça-marche) · [Sécurité](#sécurité) · [Développement](#développement)

<img src="docs/captures/salon.png" width="900" alt="Un salon de Voile : espaces à gauche, conversation au centre, membres à droite">

</div>

> [!WARNING]
> Projet expérimental : son chiffrement n'a pas été vérifié par des experts indépendants.
> Ne comptez pas dessus si votre sécurité en dépend.

## Aperçu

| Votre statut | Le profil d'un contact |
|:---:|:---:|
| <img src="docs/captures/statut.png" alt="Menu du statut : en ligne, inactif, ne pas déranger, invisible"> | <img src="docs/captures/contact.png" alt="Profil d'un contact avec son empreinte et les boutons Message, Appeler et Bloquer"> |
| **Votre profil** | **Les réglages de confidentialité** |
| <img src="docs/captures/profil.png" alt="Modification de la photo, du pseudonyme et de la bannière"> | <img src="docs/captures/reglages.png" alt="Réglages : historique, protection de l'écran, verrouillage, adresse IP et proxy"> |

*Captures prises en mode démonstration, avec des personnes fictives.*

## Fonctions

| | |
|---|---|
| 💬 **Discuter** | Messages privés, espaces avec plusieurs salons, messages éphémères (de 5 minutes à 7 jours) |
| 📎 **Partager** | Images, messages vocaux de 5 minutes au plus, fichiers de 8 Mo au plus |
| 📞 **S'appeler** | Voix, caméra et partage d'écran, détection de la voix ou appuyer pour parler |
| 📮 **Écrire aux absents** | Les messages attendent, scellés, chez d'autres utilisateurs pendant 7 jours au plus |
| 🕶️ **Rester discret** | Adresse IP cachée à vos contacts, position GPS retirée des images, fenêtre masquée dans les captures d'écran |
| 🔒 **Se protéger** | Coffre chiffré, verrouillage automatique, blocage, bouton panique qui efface tout |

## Démarrer

### 1. Compiler

Il faut macOS 11 ou plus récent, [Rust](https://rustup.rs) et les outils Xcode (`xcode-select --install`).
Depuis le dossier du projet :

```bash
cargo run --release
```

### 2. Créer votre identité

Choisissez un pseudonyme et une phrase secrète d'au moins 12 caractères.

> [!IMPORTANT]
> Personne ne peut retrouver votre phrase secrète : sans elle, votre coffre est perdu.

Pour un simple essai, choisissez **Session éphémère** : rien n'est enregistré.

### 3. Ajouter un ami

1. Cliquez sur votre nom, en bas à gauche, puis sur **Copier mon code ami** et envoyez-le à votre ami.
2. Votre ami le colle dans **Amis › Ajouter un ami**. Voile vous connecte, même derrière une box Internet.
3. Comparez votre **numéro de sécurité** de vive voix. S'il est identique, personne ne s'est interposé.

## Comment ça marche

### Trois façons de se joindre

```mermaid
flowchart LR
    A["Vous"]
    B["Votre ami"]
    R["Relais public iroh"]
    M["Boîte aux lettres<br/>d'un autre utilisateur"]
    T["Réseau Tor"]

    A -->|"code ami"| R --> B
    A -.->|"ami absent : message scellé"| M -.->|"à son retour"| B
    A ==>|"adresse .onion"| T ==> B
```

| Chemin | Quand | Qui voit votre adresse IP |
|---|---|---|
| **Relais** | Par défaut, avec un code ami | Le relais, mais pas votre contact |
| **Direct** | Si vous désactivez « Cacher mon adresse IP » | Votre contact, et le relais |
| **Tor** | Si vous réglez un proxy SOCKS5 | Ni votre contact, ni un relais |

Aucun de ces intermédiaires ne peut lire vos messages.

### L'ouverture d'une connexion

```mermaid
sequenceDiagram
    participant A as Vous
    participant B as Votre ami
    A->>B: Clés jetables X25519 et ML-KEM-768, signées Ed25519
    B->>A: Clés jetables X25519 et ML-KEM-768, signées Ed25519
    A->>B: Secret ML-KEM-768
    B->>A: Secret ML-KEM-768
    A->>B: Signature ML-DSA-65 de tout l'échange
    B->>A: Signature ML-DSA-65 de tout l'échange
    Note over A,B: Les secrets sont combinés en clés de session
    A->>B: Messages chiffrés ChaCha20-Poly1305
    B->>A: Messages chiffrés ChaCha20-Poly1305
```

Chaque étape associe un algorithme classique et un algorithme **post-quantique**, conçu pour résister aux futurs
ordinateurs quantiques. Si l'un des deux est cassé un jour, l'autre protège encore.

### Les messages pour les absents

```mermaid
sequenceDiagram
    participant A as Vous
    participant M as Boîte aux lettres
    participant B as Votre ami absent
    A->>A: Scelle le message pour votre ami
    A->>M: Dépose l'enveloppe
    Note over M: Voit le destinataire et une taille arrondie, pas le texte
    B->>M: Se connecte et prouve sa clé
    M->>B: Remet l'enveloppe, puis l'efface
    B->>B: Ouvre et vérifie la signature
```

## Sécurité

| Protection | Algorithmes |
|---|---|
| Échange de clés | X25519 + ML-KEM-768 |
| Signatures | Ed25519 + ML-DSA-65 |
| Connexions | ChaCha20-Poly1305, clé renouvelée toutes les 256 trames |
| Courrier des absents | X25519 + ML-KEM-768, puis XChaCha20-Poly1305 |
| Coffre local | Argon2id + XChaCha20-Poly1305 |

### Limites à connaître

- **Le relais en sait un peu.** Il ne peut rien lire, mais il voit les adresses IP et qui parle à qui.
- **Une boîte aux lettres aussi.** Elle sait qui lui dépose une enveloppe et à qui elle est destinée.
- **Une invitation est une clé.** Toute personne qui a le code d'un espace peut le rejoindre.
- **Un port peut être ouvert.** L'option « Accepter aussi les connexions par adresse » écoute sur toutes les interfaces réseau.
- **Les messages éphémères reposent sur la confiance.** Rien n'empêche un contact de photographier son écran.

### Utiliser Tor

1. Lancez Tor sur votre Mac.
2. Dans **Réglages**, indiquez le proxy `127.0.0.1:9050`.
3. Échangez des adresses `.onion:port` au lieu des codes amis.

Les codes amis sont alors désactivés exprès : ils contourneraient Tor et révéleraient votre adresse IP.
Pour être joignable, il vous faut votre propre service onion, à configurer dans Tor.

## Développement

```mermaid
flowchart TD
    main["main.rs<br/>démarrage"] --> app["app.rs<br/>interface"]
    app --> store["store.rs<br/>coffre chiffré"]
    app --> media["media.rs<br/>images et fichiers"]
    app --> guard["guard.rs<br/>protections locales"]
    app --> audio["audio.rs<br/>voix"]
    app --> video["video.rs<br/>caméra et écran"]
    app --> net["net.rs<br/>connexions"]
    audio --> net
    video --> net
    net --> p2p["p2p.rs<br/>codes amis, iroh"]
    net --> mailbox["mailbox.rs<br/>messages des absents"]
    net --> crypto["crypto.rs et pq.rs<br/>chiffrement"]
    mailbox --> crypto
    store --> crypto
```

| Action | Commande |
|---|---|
| Lancer les tests | `cargo test` |
| Lancer aussi ceux qui demandent Internet | `cargo test -- --include-ignored` |
| Prendre une capture de démonstration | `cargo run -- --screenshot capture.png` |
| Créer l'installateur | `./packaging/make-dmg.sh` |

L'installateur demande Python 3 avec Pillow, et les deux cibles Rust :

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
```

Il est créé dans `dist/Voile.dmg`. Il n'est pas signé avec un compte développeur Apple : macOS affichera un avertissement sur les autres Mac.

### Héberger une boîte aux lettres

Un ordinateur toujours allumé peut garder les messages des absents, sans fenêtre. Le code affiché est à coller dans les réglages de Voile.

```bash
cargo run --release -- --boite-aux-lettres 47900
```

---

<div align="center">

Projet indépendant, non affilié à Discord Inc.

</div>
