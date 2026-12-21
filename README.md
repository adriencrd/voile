<div align="center">

<img src="docs/icone.png" width="112" alt="Icône de Voile">

# Voile

**La messagerie de groupe sans compte, sans e-mail et sans serveur central.**

Salons, messages privés, appels et partage d'écran, chiffrés de bout en bout.

![macOS, Windows et Linux](https://img.shields.io/badge/macOS%20%C2%B7%20Windows%20%C2%B7%20Linux-1E1F22)
![Rust](https://img.shields.io/badge/Rust-2021-6A5AE0)
![Chiffrement hybride post-quantique](https://img.shields.io/badge/chiffrement-hybride%20post--quantique-23A55A)
![Statut expérimental](https://img.shields.io/badge/statut-exp%C3%A9rimental-F0B232)

[Comment ça marche](#comment-ça-marche) · [Est-ce sécurisé ?](#est-ce-vraiment-sécurisé-) · [Aperçu](#aperçu) · [Démarrer](#démarrer) · [Compiler](#compiler-voile) · [Développement](#développement)

<img src="docs/captures/salon.png" width="900" alt="Un salon de Voile : espaces à gauche, conversation au centre, membres à droite">

</div>

## L'idée en 30 secondes

Sur une messagerie classique, tout passe par les serveurs d'une entreprise : votre compte, vos contacts, vos messages.
Voile n'a pas de serveur à lui. **Les messages vont d'un ordinateur à l'autre, dans une enveloppe que seul le destinataire peut ouvrir.**

| | Messagerie avec serveur central | Voile |
|---|---|---|
| **Votre identité** | Un compte, souvent lié à un e-mail ou un numéro | Une clé différente pour chaque contact, créée sur votre ordinateur |
| **Vos messages** | Enregistrés sur des serveurs | Chez vous et chez vos destinataires |
| **Mot de passe oublié** | L'entreprise vous aide | Personne ne peut vous aider |

## Comment ça marche

### 1. Une identité différente pour chaque contact

Voile n'a ni compte, ni numéro, ni identifiant unique. Chaque fois que vous invitez quelqu'un, votre ordinateur crée une **identité neuve, réservée à cette personne**.

```mermaid
flowchart LR
    V["Vous"] --- I1["Identité 1<br/>et son adresse Tor"] --- A["Camille"]
    V --- I2["Identité 2<br/>et son adresse Tor"] --- B["Sacha"]
    V --- I3["Identité 3<br/>et son adresse Tor"] --- C["L'espace « Atelier »"]
```

- La **clé secrète** de chaque identité ne quitte jamais votre ordinateur. Elle est rangée dans un **coffre chiffré**, ouvert par votre phrase secrète.
- Le **code ami** sert à vous trouver et à vérifier que c'est bien vous. Il ne marche **qu'une fois** : le premier qui l'utilise devient le contact, et le code ne sert plus à personne d'autre.
- **Vos contacts ne peuvent pas vous reconnaître en comparant leurs codes.** Clés, adresse Tor et boîte aux lettres : tout est différent.
- **Supprimer un contact détruit son identité.** Son adresse n'existe plus : il ne peut plus jamais vous joindre.

Le pseudonyme et la photo, eux, sont les mêmes partout, sauf si vous cochez **Incognito** : cette personne voit alors un pseudonyme au hasard, sans photo ni description.

### 2. Vous vous connectez à un ami

Vous collez son code ami, et Voile le retrouve à travers **Tor**, intégré à Voile et activé dès le départ.
Tor fait passer la connexion par plusieurs relais choisis au hasard, trois de votre côté et trois du côté de votre ami.
Aucun ne sait à la fois qui vous êtes et à qui vous parlez.

```mermaid
flowchart LR
    A["Votre ordinateur<br/>chiffre"] --> T1["1er relais Tor<br/>voit votre adresse IP,<br/>pas votre ami"] --> T2["Relais suivants<br/>ne voient ni l'un<br/>ni l'autre"] --> B["Ordinateur de votre ami<br/>déchiffre"]
```

Le code ami **est** une adresse Tor : il n'y a rien d'autre à échanger ni à régler.
Avant le premier message, les deux ordinateurs se prouvent leur identité, puis fabriquent ensemble une clé que personne d'autre ne connaît.

### Le mode anonyme

Un interrupteur, en bas à gauche, montre l'état de Tor et permet de le couper ou de le remettre à tout moment.

| | 🟢 Mode anonyme (par défaut) | 🟠 Mode anonyme coupé |
|---|---|---|
| **Chemin** | Tor uniquement | Un relais public [iroh](https://www.iroh.computer/), plus rapide |
| **Qui voit votre adresse IP** | Le 1er relais Tor, qui ignore à qui vous parlez | Le relais iroh |
| **Qui sait à qui vous parlez** | Personne | Le relais iroh |
| **Vitesse** | Messages rapides, appels un peu décalés | Tout est rapide |
| **Contenu des messages** | Chiffré | Chiffré |

Même mode coupé, vous restez joignable par les amis qui gardent Tor. Le mode anonyme, lui, ne laisse jamais rien passer en dehors de Tor :
si Tor ne marche pas, rien ne part.

### 3. Vous envoyez un message

```mermaid
flowchart LR
    E["Vous écrivez"] --> S["Voile chiffre<br/>et arrondit la taille"] --> C{"Votre ami<br/>est connecté ?"}
    C -->|"oui"| D["Le message arrive<br/>tout de suite"]
    C -->|"non"| M["Enveloppe scellée chez<br/>un autre utilisateur"] --> D2["Remise à son retour"]
```

Les appels, la caméra et le partage d'écran passent par la même connexion chiffrée.

### 4. Votre ami est absent

Votre ami vous a indiqué d'avance où déposer son courrier : chez l'un de **ses** contacts, qui lui sert de **boîte aux lettres**. Vous ne savez pas chez qui, et cette personne ne sait pas que la lettre vient de vous.

```mermaid
sequenceDiagram
    participant A as Vous
    participant M as Boîte aux lettres
    participant B as Votre ami
    A->>M: Dépose une enveloppe scellée
    Note over M: Ne peut pas l'ouvrir
    B->>M: Revient et prouve son identité
    M->>B: Remet l'enveloppe, puis l'efface
    Note over B: Ouvre et vérifie la signature
```

#### Pourquoi l'enveloppe est scellée

Votre message passe par l'ordinateur de quelqu'un d'autre : un contact de votre ami, un membre d'un espace, ou une boîte aux lettres autonome.
Cette personne doit pouvoir le garder et le remettre, **sans jamais pouvoir le lire ni le modifier**.

#### Pourquoi personne d'autre que votre ami ne peut l'ouvrir

Le code ami de votre ami fonctionne comme un **cadenas ouvert** : tout le monde peut s'en servir pour fermer une enveloppe, mais seule sa **clé secrète**, qui ne quitte jamais son ordinateur, peut l'ouvrir.

| Protection | Ce qu'elle empêche |
|---|---|
| **Deux cadenas à la fois** (X25519 et ML-KEM-768) | Il faudrait casser les deux, dont un conçu pour résister aux ordinateurs quantiques. |
| **Un cadenas neuf par enveloppe** | Deux enveloppes ne se ressemblent jamais, même pour un message identique. |
| **L'expéditeur est écrit à l'intérieur**, et la lettre est déposée sous une identité jetable | La boîte aux lettres ne sait pas qui a envoyé l'enveloppe. |
| **Votre signature est à l'intérieur** | Personne ne peut fabriquer une fausse enveloppe en votre nom. |
| **Un sceau sur le contenu** (XChaCha20-Poly1305) | La moindre modification est repérée, et l'enveloppe est rejetée. |
| **La taille est arrondie** au multiple de 512 octets | La taille en dit moins sur le contenu. |
| **Seul le destinataire peut la retirer** | La boîte ne remet le courrier qu'à celui qui prouve, en se connectant, qu'il détient la clé secrète. |

La boîte aux lettres voit seulement **la clé du destinataire** (celle qu'il réserve à son correspondant, pas celle qu'elle connaît), **quand** elle a été déposée et sa **taille arrondie**.

Il faut avoir déjà été connecté une fois à cet ami : c'est à ce moment que Voile reçoit son cadenas post-quantique.

#### Combien de temps faudrait-il pour la forcer ?

Sans la clé secrète, il faudrait essayer un nombre de combinaisons qui s'écrit avec **39 chiffres**.

| Qui essaie | Temps estimé |
|---|---|
| Un ordinateur ordinaire | Des milliards de milliards de fois l'âge de l'Univers |
| Une puissance de calcul aussi grande que tout le réseau Bitcoin réuni | Environ 10 milliards d'années, à peu près l'âge de l'Univers |
| Un futur ordinateur quantique assez puissant | Il pourrait casser le premier cadenas (X25519), mais pas le second (ML-KEM-768). L'enveloppe reste fermée. |

Ces durées sont des ordres de grandeur. Elles supposent qu'aucune faiblesse n'est découverte dans ces algorithmes, qui sont des standards publics, étudiés depuis des années.

**En pratique, personne n'essaie de forcer le cadenas.** Les vrais risques sont ailleurs :

| Point faible | Ce qu'il faut faire |
|---|---|
| **Une phrase secrète facile à deviner** protège mal le coffre qui contient votre clé. Chaque essai est volontairement lent, mais un mot de passe courant peut tomber en quelques heures. | Choisissez au moins 6 mots tirés au hasard : il faudrait alors des millions d'années, même avec beaucoup d'ordinateurs. |
| **Un ordinateur piraté** voit ce que vous voyez. | Gardez votre système à jour. |
| **Un faux code ami** fait sceller l'enveloppe pour la mauvaise personne. | Comparez le numéro de sécurité de vive voix. |

#### Combien de temps est-elle gardée ?

- **L'enveloppe reste scellée pour toujours.** Le temps ne l'ouvre pas, et rien n'expire qui la rendrait lisible : seul votre ami peut l'ouvrir.
- **Elle est gardée 7 jours au plus**, puis effacée. Une semaine laisse à votre ami le temps de revenir, sans que les boîtes accumulent du courrier indéfiniment.
- **Elle est effacée une fois sa réception confirmée**, jamais avant : une connexion coupée ne la perd pas.
- **Les boîtes ont des limites :** 12 Mo par enveloppe, 200 enveloppes par destinataire, les plus anciennes partant en premier, et 256 Mo au total.
- **Fermer Voile ne la perd pas.** Elle est gardée sur le disque, chiffrée une seconde fois. Mais celui qui la garde doit être connecté pour la recevoir et la remettre : une [boîte aux lettres autonome](#héberger-une-boîte-aux-lettres) est plus sûre.
- **Votre message n'est jamais oublié.** Tant que votre ami n'a pas confirmé, Voile le garde et le renvoie.

Une limite à connaître : l'enveloppe n'a pas de clé jetable du côté de votre ami. Si sa clé secrète était volée un jour, quelqu'un qui aurait copié l'enveloppe pourrait l'ouvrir, même après les 7 jours.

### 5. Vous discutez en groupe

Un **espace** regroupe des salons. Il n'est hébergé nulle part : ses membres connectés se transmettent les messages.
Chaque message est **signé par son auteur**, donc un membre qui le transmet ne peut pas le modifier sans que cela se voie.

## Est-ce vraiment sécurisé ?

**En bref :** le contenu de vos messages est très bien protégé. Avec le mode anonyme, activé par défaut, votre adresse IP et vos contacts le sont aussi.
Les algorithmes utilisés sont des standards reconnus.

| Ce qui est protégé | Niveau | Pourquoi |
|---|:---:|---|
| Le contenu des messages et des appels | 🟢 Fort | Chiffré de votre ordinateur à celui du destinataire, sans option pour le désactiver |
| L'identité de vos contacts | 🟢 Fort | Forte une fois le numéro de sécurité comparé |
| Les données sur votre disque | 🟢 Fort | Coffre chiffré, aussi solide que votre phrase secrète |
| Votre adresse IP | 🟢 Fort | Cachée par Tor à vos contacts et aux relais, sauf au premier |
| Qui parle à qui | 🟢 Fort | Tor ne laisse à aucun relais les deux bouts. 🟠 Partiel si vous coupez le mode anonyme |
| Un ordinateur déjà piraté | 🔴 Aucun | Un logiciel espion voit la même chose que vous |

### Qui peut voir quoi ?

| | Lire vos messages | Voir votre adresse IP | Savoir à qui vous parlez |
|---|:---:|:---:|:---:|
| **Votre destinataire** | Oui | Non | Oui |
| **Les membres d'un espace** | Oui, ceux de l'espace | Non | Oui, dans l'espace |
| **Une boîte aux lettres** | Non | Non | Elle sait qu'un de ses contacts reçoit du courrier, pas de qui |
| **Deux contacts qui comparent** | Non | Non | Non : ils voient deux identités sans lien ¹ |
| **Les relais Tor** | Non | Le premier seulement | Non |
| **Votre fournisseur Internet** | Non | Oui | Non : il voit seulement que vous utilisez Tor |
| **Le relais iroh** *(mode anonyme coupé)* | Non | Oui | Oui |

¹ Sauf s'ils voient le même pseudonyme ou la même photo : cochez **Incognito** pour l'éviter. Votre présence en ligne aux mêmes heures reste aussi un indice.

### Et si…

| Situation | Que se passe-t-il ? |
|---|---|
| **Quelqu'un intercepte la connexion** | Il n'obtient que des données illisibles. |
| **Quelqu'un se fait passer pour votre ami** | Le code ami contient l'empreinte de ses clés. Si elles ne correspondent pas, la connexion est refusée. |
| **On vous donne un faux code ami** | Voile ne peut pas le deviner. Comparer le **numéro de sécurité** de vive voix le révèle. |
| **On vole votre ordinateur éteint ou verrouillé dans Voile** | Le coffre est chiffré. Chaque essai de phrase secrète est volontairement lent. |
| **On vole l'une de vos clés secrètes** | On peut se faire passer pour vous auprès de ce contact seulement, et ouvrir les enveloppes pour absents interceptées. Les discussions en direct déjà passées restent illisibles. |
| **Un ordinateur quantique apparaît** | Chaque protection combine un algorithme classique et un algorithme conçu pour y résister. |
| **Quelqu'un intercepte un code ami** | S'il l'utilise avant votre ami, votre ami ne pourra pas s'en servir : supprimez ce contact et créez un autre code. Une fois utilisé, le code ne vaut plus rien. |
| **Quelqu'un vous harcèle** | Bloquez-le : ses connexions sont refusées et ses messages masqués. |

### Comment la connexion est protégée

<details>
<summary><b>Voir les étapes techniques</b></summary>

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
    A->>B: Messages chiffrés
    B->>A: Messages chiffrés
```

| Protection | Algorithmes |
|---|---|
| Échange de clés | X25519 + ML-KEM-768 |
| Signatures | Ed25519 + ML-DSA-65 |
| Connexions | ChaCha20-Poly1305, clé renouvelée toutes les 256 trames |
| Courrier des absents | X25519 + ML-KEM-768, puis XChaCha20-Poly1305 |
| Coffre local | Argon2id (64 Mo, 3 passes) + XChaCha20-Poly1305 |

- Les clés jetables changent à chaque connexion : voler une clé plus tard ne permet pas de relire les connexions passées.
- La taille des messages est arrondie au multiple de 512 octets supérieur, pour en dire moins sur leur contenu.
- Tor utilise un chiffrement classique. Celui de Voile, post-quantique, passe à l'intérieur : vos messages restent protégés même si Tor était un jour cassé.
- Votre clé reste en mémoire : Tor ne l'écrit jamais sur le disque, un test automatique le vérifie.
- La signature ML-DSA d'un message de groupe n'est vérifiée que si vous avez déjà rencontré son auteur. La signature Ed25519 l'est toujours.

</details>

### Les limites à connaître

- **Une invitation ouvre l'espace.** Toute personne qui a le code peut entrer. Son créateur peut **exclure un membre** ou **renouveler l'invitation** : l'espace change alors de clé secrète, et les anciens codes ne marchent plus.
- **La présence peut trahir.** Deux contacts qui se parlent peuvent remarquer que vous vous connectez et partez aux mêmes heures.
- **Vos boîtes aux lettres sont tenues par vos contacts.** Si un contact et celui qui garde ses lettres pour vous se liguent, ils peuvent comprendre qu'ils parlent à la même personne. Une boîte autonome à vous l'évite.
- **Chaque identité est une adresse Tor à mettre en ligne.** Avec beaucoup de contacts, Voile met quelques minutes à être joignable par tous après le démarrage.
- **Les anciens contacts gardent l'ancienne identité commune.** Pour les séparer, échangez un nouveau code.
- **Les messages éphémères reposent sur la confiance.** Un contact peut photographier son écran.
- **Le bouton panique efface le coffre**, mais un SSD peut garder des traces de l'ancien fichier, qui restent chiffrées.
- **Les connexions par adresse ouvrent un port.** L'option est désactivée par défaut, et ne marche que mode anonyme coupé. Elle utilise l'identité commune.
- **Tor n'est pas magique.** Quelqu'un qui surveille à la fois votre connexion et celle de votre ami pourrait rapprocher les horaires.
- **Les appels par Tor sont un peu décalés.** Coupez le mode anonyme pour un appel plus fluide, en sachant ce que cela révèle.
- **L'historique n'est pas gardé par défaut.** Les messages disparaissent à la fermeture, sauf vos messages privés qui ne sont pas encore arrivés.

### Selon votre système

| | macOS | Windows | Linux |
|---|:---:|:---:|:---:|
| Messages, groupes et chiffrement | ✅ | ✅ | ✅ |
| Verrouillage automatique | ✅ | ✅ | 🟠 ¹ |
| Fenêtre masquée dans les captures d'écran | ✅ | ✅ | ❌ |
| Fichiers reçus marqués « venus d'Internet » | ✅ | ✅ | ❌ ² |

¹ Voile compte le temps sans action dans sa propre fenêtre, pas sur tout l'ordinateur. Si la fenêtre est cachée, le verrouillage peut attendre votre retour.<br>
² Les fichiers sont enregistrés sans droit d'exécution.

La version Mac est la plus éprouvée. Sur Windows et Linux, les appels, la caméra et le partage d'écran n'ont pas encore été essayés sur de vraies machines.

### Les bons réflexes

1. Choisissez une phrase secrète longue, que vous n'utilisez nulle part ailleurs.
2. Comparez le numéro de sécurité avec chaque contact important.
3. Envoyez les invitations par un canal sûr.
4. Gardez le mode anonyme, sauf pour un appel qui doit être fluide.

### Utiliser votre propre Tor

Inutile en temps normal : Voile a son propre Tor. Mode anonyme coupé, les **Réglages** acceptent un proxy SOCKS5, par exemple `127.0.0.1:9050`.
Il sert aux adresses `ip:port` ; les codes amis passent toujours par le Tor de Voile.

## Aperçu

| Votre statut | Le profil d'un contact |
|:---:|:---:|
| <img src="docs/captures/statut.png" alt="Menu du statut : en ligne, inactif, ne pas déranger, invisible"> | <img src="docs/captures/contact.png" alt="Profil d'un contact : identité réservée, incognito, bloquer, supprimer"> |
| **Inviter un ami** | **Les réglages de confidentialité** |
| <img src="docs/captures/amis.png" alt="Codes amis à usage unique, un par personne"> | <img src="docs/captures/reglages.png" alt="Réglages : historique, protection de l'écran, verrouillage, adresse IP et proxy"> |

*Captures prises en mode démonstration, avec des personnes fictives.*

## Fonctions

| | |
|---|---|
| 💬 **Discuter** | Messages privés, espaces avec plusieurs salons, messages éphémères (de 5 minutes à 7 jours) |
| 📎 **Partager** | Images, messages vocaux de 5 minutes au plus, fichiers de 8 Mo au plus |
| 📞 **S'appeler** | Voix, caméra et partage d'écran, détection de la voix ou appuyer pour parler |
| 📮 **Écrire aux absents** | Les messages attendent, scellés, chez d'autres utilisateurs pendant 7 jours au plus |
| 🕶️ **Rester discret** | Une identité par contact, mode incognito, adresse IP cachée par Tor, position GPS retirée des images, fenêtre masquée dans les captures d'écran |
| 🔒 **Se protéger** | Coffre chiffré, verrouillage automatique, blocage, bouton panique qui efface tout |

## Démarrer

### 1. Installer Voile

Suivez les étapes de [Compiler Voile](#compiler-voile), puis ouvrez l'application.

### 2. Créer votre identité

Choisissez un pseudonyme et une phrase secrète d'au moins 12 caractères.

> [!IMPORTANT]
> Personne ne peut retrouver votre phrase secrète : sans elle, votre coffre est perdu.

Pour un simple essai, choisissez **Session éphémère** : rien n'est enregistré.

### 3. Ajouter un ami

1. Dans **Amis › Ajouter un ami**, cliquez sur **Créer un code** et envoyez-le à votre ami. Un code par personne.
2. Votre ami le colle dans **Amis › Ajouter un ami**. Voile vous connecte, même derrière une box Internet.
3. Comparez votre **numéro de sécurité** de vive voix. S'il est identique, personne ne s'est interposé.

Au premier lancement, la connexion à Tor prend environ une minute : attendez que le bandeau en bas à gauche passe au vert.

## Compiler Voile

### Ce qu'il faut

- Environ 2 Go d'espace libre, ou 6 Go pour créer l'installateur Mac
- [Git](https://git-scm.com/downloads)
- Les outils de votre système :

<details>
<summary><b>macOS</b> (11 ou plus récent)</summary>

```bash
xcode-select --install
```

</details>

<details>
<summary><b>Windows</b> (10 ou 11, 64 bits)</summary>

Installez les [Build Tools for Visual Studio](https://visualstudio.microsoft.com/fr/visual-cpp-build-tools/) en cochant **Développement Desktop en C++**.

</details>

<details>
<summary><b>Linux</b> (Ubuntu 24.04 ou équivalent)</summary>

```bash
sudo apt-get install build-essential pkg-config libclang-dev libasound2-dev libpipewire-0.3-dev libdbus-1-dev libwayland-dev libegl-dev libgbm-dev libxcb1-dev libxcb-randr0-dev libxcb-shm0-dev libxkbcommon-dev libxkbcommon-x11-0
```

</details>

- **Rust 1.92 ou plus récent**, à installer depuis [rustup.rs](https://rustup.rs). S'il est déjà installé, mettez-le à jour :

  ```bash
  rustup update stable
  ```

### 1. Récupérer le code

```bash
git clone https://github.com/adriencrd/voile.git
```

```bash
cd voile
```

### 2. Compiler et lancer

```bash
cargo run --release
```

La première compilation télécharge les bibliothèques et prend de une à plusieurs minutes selon l'ordinateur. Les suivantes sont bien plus rapides.
Le programme est créé ici : `target/release/voile` (`voile.exe` sous Windows). Il fonctionne seul, sans installation.

### 3. Créer l'installateur Mac (facultatif)

Cette étape fabrique une vraie application Mac, pour les puces Apple et Intel. Ajoutez d'abord les deux cibles Rust :

```bash
rustup target add aarch64-apple-darwin x86_64-apple-darwin
```

Installez Pillow, qui sert à dessiner l'icône :

```bash
python3 -m pip install --user pillow
```

Puis lancez la fabrication :

```bash
./packaging/make-dmg.sh
```

| Résultat | Emplacement |
|---|---|
| L'application | `dist/Voile.app` |
| L'installateur | `dist/Voile.dmg` |

Ouvrez `Voile.dmg` et glissez Voile dans **Applications**.

### Versions compilées par GitHub

À chaque modification de la branche principale, GitHub compile et teste Voile sur Windows et Linux.
Les programmes se téléchargent dans l'onglet **Actions** : ouvrez la dernière compilation, puis **Artifacts**. Il faut être connecté à GitHub.

### En cas de problème

| Message | Solution |
|---|---|
| `cargo: command not found` | Fermez puis rouvrez le Terminal après avoir installé Rust. |
| `requires rustc 1.92 or newer` | Lancez `rustup update stable`. |
| `No module named 'PIL'` | Pillow manque : reprenez l'étape 3. |
| `externally-managed-environment` | Votre Python vient de Homebrew. Lancez `python3 -m venv .venv && source .venv/bin/activate && pip install pillow`, puis relancez la fabrication dans le même Terminal. |
| macOS bloque l'application sur un autre Mac | Elle n'est pas signée avec un compte développeur Apple. Autorisez-la dans **Réglages Système › Confidentialité et sécurité**. |
| Windows affiche « Windows a protégé votre ordinateur » | Le programme n'est pas signé. Si vous lui faites confiance, cliquez sur **Informations complémentaires**, puis **Exécuter quand même**. |

Pour libérer l'espace pris par la compilation : `cargo clean`.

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

### Héberger une boîte aux lettres

Un ordinateur toujours allumé peut garder votre courrier, sans fenêtre et sans ouvrir de port : tout passe par Tor. Le code affiché est à coller dans les réglages de Voile. Ne le donnez à personne : Voile crée lui-même une adresse différente pour chaque contact.

```bash
cargo run --release -- --boite-aux-lettres
```

---

<div align="center">

Projet indépendant, non affilié à Discord Inc.

</div>
