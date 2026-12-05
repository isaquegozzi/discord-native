# Benchmark nativo offline — Etapa 5

Execute após concluir os testes e o build, sem cargo/rustc simultâneos:

```sh
python -B -m unittest discover -s native-egui/tests -p 'test_*.py'
DISPLAY=:97 WINIT_UNIX_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1 python -B native-egui/scripts/benchmark-native.py ./discord-native-egui
DISPLAY=:97 WINIT_UNIX_BACKEND=x11 LIBGL_ALWAYS_SOFTWARE=1 python -B native-egui/scripts/benchmark-native.py ./discord-native-egui --demo --protocol-load
```

Xvfb :97: tela1280x900x24; janela1100x760; DPR1. Duas rodadas de30s por
cenário, amostras alvo100ms. A carga expandida retém150servidores/3000canais,
1DM,512mensagens de10mil, codecs Opus e2sessões MLS prontas sintéticas.
Nenhuma conta, hardware físico ou conexão oficial participa desta carga.
Não usar --public-bootstrap: essa opção é histórica e foi removida do produtor.

O harness valida marcadores NATIVE_READY/NATIVE_DONE estritos, três frames
anteriores mais1s de estabilização,30s após READY e saída natural. Detecta build
concorrente, helpers/processos, bibliotecas de browser e lacunas acima500ms.
Reutiliza apenas os coletores locais em benchmark-support. Perfis, dados por
amostra e smaps_rollup numéricos ficam em work/native-egui/{profiles,bench}.

Relata PSS da árvore, RSS somado, número de processos e CPU percentual de um
núcleo nas fases startup/steady/final5s. Metas: mediana PSS final5s<150MiB login
ou<220MiB demo/carga, CPU idle<=5%, um processo observado. Saída0 exige medição
válida, meta RAM e CPU aprovadas; saída2 indica falha/inelegibilidade.

Repaint count e término espontâneo verificam o contrato offline de renderização
e resposta a prazo. Não medem latência de interação autenticada; helpers com
vida menor que100ms podem escapar. Nenhuma métrica substitui teste manual de
interoperabilidade. Resultados atuais: STAGE5_REPORT.md na raiz do projeto.

## Escala explícita

O coletor aceita `--dpr 1|1.25|1.5|1.75|2` (padrão 1).
As frações suportadas são exatas em f32, como o DPR do egui. Ele define
`WINIT_X11_SCALE_FACTOR` no processo filho e exige o DPR solicitado nos dois
marcadores; uma divergência torna a medição inelegível. A geometria continua
1100×760 **pontos lógicos**. Para DPR2 use uma tela Xvfb de pelo menos
2300×1600x24 e passe `--dpr 2` em cada cenário. Não basta uma captura2x nem mudar
a variável de ambiente sem solicitar a escala ao coletor. READY/DONE medem a
escala efetiva do produtor; não medem latência interativa ou conta autenticada.

## Rodada 4 — comparação reproduzível de Performance

Depois do build release do owner `performance` **pelo wrapper global**, no
diretório da worktree Performance do disco Downloads, execute pelo mesmo wrapper:

```sh
python3 "../../shared/build/with-build-slot.py" --owner performance -- \
  bash native-egui/scripts/benchmark-round4-performance.sh \
  "../../../integrations/20261018-172458/repo/discord-native-egui" \
  "../../../cache/r4/targets/performance/release/discord-native-egui"
```

O script utiliza somente Xvfb isolado `:197`, DPR1, 1100×760, GL por software,
perfis XDG separados e o **mesmo coletor** para baseline e alterado. Faz uma
rodada de 30 segundos por binário/cenário (login offline e carga sintética
`--demo --protocol-load`). Valida marcadores, janelas completas, ausência de
compilador concomitante e URLs/credenciais ausentes. Compara apenas arquivos
elegíveis de configurações iguais, produzindo `work/r4-performance/`
(`login-comparison.json`, `protocol-comparison.json`, hashes e paths dos brutos).
**Uma única repetição por cenário não estima variabilidade entre rodadas**;
relate os deltas observados, não economia de RAM causalmente comprovada.

Ao final, realiza separadamente um screenshot sintético
`--preview-chat friends --preview-size 780x400 --preview-zoom 125`, verificado
como PNG. A captura valida a opção offline, **não** mede GPU VRAM, FPS, PSS ou
uma sessão real de streaming. O layout responsivo final de 125% necessita
combinação separada com o commit Visual do integrador. Falha em qualquer
benchmark ou na captura produz retorno não zero; resultados parciais não devem
ser relatados como comparação completa.
