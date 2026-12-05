# Discord Native

Cliente desktop nativo e experimental em **Rust + egui/eframe**, construído sem Electron ou motor de navegador, com foco em baixo consumo de memória, interface responsiva e testes offline determinísticos.

> **Aviso:** projeto independente de estudo e engenharia de sistemas, sem vínculo ou endosso do Discord. Discord é uma marca de seus respectivos titulares. Em desenvolvimento contínuo, com foco atual em **Linux (X11/Wayland)**.

---

## O que o projeto implementa

- **Interface nativa leve (`native-egui`)**: construída em Rust com `egui`/`eframe` e componentes Fastframe (ícones, emojis, tray), sem WebView/Chromium na renderização principal e com virtualização de histórico de mensagens.
- **Camada de rede e protocolo**: cliente REST/Gateway v10 com timeouts, origens explícitas e comandos tipados, além de fluxo de Remote Auth (QR v2 com RSA-OAEP SHA-256) e persistência de sessão via **Linux Secret Service / keyring** (sem armazenamento de senha em texto puro).
- **Voz, áudio e criptografia ponta a ponta (DAVE)**: integração em C++/Rust com `libdave` (MLS), transporte UDP/RTP, áudio com **CPAL** e **Opus**, e cifra **XChaCha20-Poly1305**, além de diagnóstico local de dispositivos de áudio.
- **Modo offline e benchmarks**: modo `--demo` e carga sintética de protocolo (`--protocol-load`) usando o mesmo `AppState` e a mesma UI do aplicativo, permitindo testar desempenho e consumo de memória sem conectar a uma conta real.

---

## Estrutura do repositório

```text
.
├── native-egui/          # Crate principal em Rust (UI egui, Gateway/REST, voz, mídia e testes)
│   ├── crates/           # Crates internos (ex.: native-media)
│   ├── src/              # Código-fonte principal
│   ├── tests/            # Testes de integração offline (Rust + Python)
│   ├── scripts/          # Scripts de build, empacotamento Linux e benchmarks
│   ├── vendor/           # Patch local do eframe (Wayland) e fixtures de teste DAVE
│   └── LICENSES/         # Licenças das dependências empacotadas
├── native-deps/libdave/  # Dependência nativa DAVE/MLS fixada e metadados de proveniência
├── captcha-helper/       # Subprocesso isolado e descartável para desafio manual quando exigido
├── benchmark-support/    # Utilitários de amostragem de memória e benchmarks
└── run-native.sh         # Script auxiliar de execução local
```

---

## Como compilar e testar (Linux)

### Pré-requisitos

- Toolchain **Rust** (edition 2024 / stable) e compilador **C++17** (`g++` ou `clang++`)
- Bibliotecas de desenvolvimento Linux para áudio/janela (ALSA, Opus, X11/Wayland, OpenGL/EGL, D-Bus/Secret Service) e GTK3/WebKitGTK para o `captcha-helper`
- **Python 3** (para scripts de build, benchmark e testes auxiliares)

### Build e testes offline

```bash
# Rodar a suíte de testes (offline / loopback)
native-egui/scripts/build.sh test

# Compilar os binários em modo release
native-egui/scripts/build.sh
```

### Executar localmente

```bash
# Modo demonstração offline (sem rede nem conta)
./run-native.sh --demo

# Modo demonstração com carga sintética de protocolo (Opus + MLS local)
./run-native.sh --demo --protocol-load

# Diagnóstico local de dispositivos de áudio
./run-native.sh --test-audio-devices
```

Mais detalhes técnicos estão em [`native-egui/README.md`](native-egui/README.md).

---

## Estado atual

- **Linux (X11/Wayland):** ambiente principal de desenvolvimento e testes offline.
- **Windows:** estrutura inicial e preflight presentes, ainda sem build validado.
- **Compatibilidade:** trata-se de um protótipo de engenharia em evolução; recursos de voz, mídia e protocolo em ambiente externo dependem de validação contínua e não representam garantia de paridade com o cliente oficial.

## Licença

Distribuído sob a licença **MIT**. Veja [`LICENSE`](LICENSE) para mais detalhes. As licenças de componentes de terceiros estão preservadas em [`native-egui/LICENSES/`](native-egui/LICENSES/).
