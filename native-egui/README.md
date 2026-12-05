# native-egui

Crate principal do **Discord Native**, escrito em Rust com `egui`/`eframe` e componentes Fastframe (sem motor de navegador na renderização principal).

## Execução (a partir da raiz do repositório)

```sh
./run-native.sh --demo
./run-native.sh --demo --protocol-load
./run-native.sh --live
./run-native.sh --test-audio-devices
```

O modo padrão de validação é offline. Os modos `--demo` e `--live` compartilham o mesmo `AppState` e a mesma interface; a carga de protocolo (`--protocol-load`) exercita `READY` sintético, virtualização de 10 mil mensagens (512 retidas em janela), Opus e MLS/DAVE local sem exigir conta autenticada.

## Arquitetura e segurança

- **REST e Gateway v10**: timeouts explícitos, origens verificadas, redirects/proxy desativados e comandos tipados.
- **Autenticação e sessão**:
  - Remote Auth (QR v2) com RSA-OAEP SHA-256 e verificação de fingerprint.
  - Alternativa por e-mail/senha com TOTP/backup e desafio CAPTCHA manual isolado (`captcha-helper`).
  - Persistência de sessão via **Linux Secret Service / keyring**; senhas nunca são salvas em disco e não há fallback de credenciais em texto puro.
- **Voz e áudio (v8 + DAVE)**:
  - Negociação DAVE usando `libdave` (MLS) com transporte UDP/RTP, áudio Opus e cifra **XChaCha20-Poly1305**.
  - Captura e reprodução via **CPAL** (dispositivos selecionados por ID), controles de ganho/mute/deafen/gate, monitor local e supressão de ruído via **SpeexDSP** (`libspeexdsp`).
  - Diagnóstico local de dispositivos (`--test-audio-devices`) mede níveis sem gravar áudio.

## Build e testes

```sh
# Testes offline (Rust + captcha-helper)
native-egui/scripts/build.sh test

# Build release
native-egui/scripts/build.sh
```

Dependências nativas DAVE ficam em `../native-deps/libdave`. Licenças das dependências empacotadas e fixtures de referência estão preservadas em [`LICENSES/`](LICENSES/) e `vendor/dave-fixture/`.
