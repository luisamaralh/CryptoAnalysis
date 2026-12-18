## Remediação Automática de Dependências SCA — `CryptoAnalysis`

Este Pull Request foi gerado automaticamente pelo framework **`sca_remediator`** com base nos achados do **Veracode SCA**.

### Resumo
- **Dependências atualizadas:** 8
- **Revertidas (falha de validação):** 1
- **Ignoradas / Migração manual (T4–T5):** 6
- **Relatório completo no repositório:** `sca-remediation-report.md`

### Impacto de Segurança (Re-Scan Veracode SCA)
| Métrica | Antes | Depois | Delta |
| --- | ---: | ---: | ---: |
| **Bibliotecas vulneráveis** | 16 | 9 | -7 |
| **Total de achados (vuln × lib)** | 88 | 68 | -20 |
| **Critical** | 10 | 8 | -2 |
| **High** | 45 | 35 | -10 |
| **Medium** | 31 | 24 | -7 |
| **Low** | 2 | 1 | -1 |
| **Novas vulnerabilidades introduzidas** | — | 1 | — |

### Alterações Aplicadas
| Fix ID | Biblioteca | Versão | Estratégia | Validação |
| --- | --- | --- | --- | --- |
| `SCA-896-286` | `com.google.code.gson:gson` | `2.8.6` → `2.8.9` | `direct_literal` | OK |
| `SCA-122-280` | `commons-io:commons-io` | `2.8.0` → `2.14.0` | `direct_literal` | OK |
| `SCA-4976949-421` | `org.soot-oss:soot` | `4.2.1` → `4.4.1` | `direct_property` | OK |
| `SCA-4128-2110` | `org.apache.logging.log4j:log4j-core` | `2.11.0` → `2.25.4` | `transitive_pin` | OK |
| `SCA-181-340` | `com.google.protobuf:protobuf-java` | `3.4.0` → `3.25.5` | `transitive_pin` | OK |
| `SCA-300-2112` | `com.fasterxml.jackson.core:jackson-core` | `2.11.2` → `2.18.11` | `transitive_pin` | OK |
| `SCA-1657476-4835` | `io.github.classgraph:classgraph` | `4.8.35` → `4.8.112` | `transitive_pin` | OK |
| `SCA-104-311` | `org.apache.commons:commons-lang3` | `3.11` → `3.18.0` | `transitive_pin` | OK |

<details>
<summary>Vulnerabilidades eliminadas (21)</summary>

| CVE / ID | CVSS v3 | Biblioteca |
| --- | ---: | --- |
| `CVE-2021-44228` | 10.0 | `org.apache.logging.log4j:log4j-core:2.11.0` |
| `CVE-2021-45046` | 9.0 | `org.apache.logging.log4j:log4j-core:2.11.0` |
| `CVE-2021-47621` | 7.5 | `io.github.classgraph:classgraph:4.8.35` |
| `CVE-2022-25647` | 7.5 | `com.google.code.gson:gson:2.8.6` |
| `CVE-2022-3171` | 7.5 | `com.google.protobuf:protobuf-java:3.4.0` |
| `CVE-2022-3509` | 7.5 | `com.google.protobuf:protobuf-java:3.4.0` |
| `CVE-2022-3510` | 7.5 | `com.google.protobuf:protobuf-java:3.4.0` |
| `CVE-2024-7254` | 7.5 | `com.google.protobuf:protobuf-java:3.4.0` |
| `CVE-2025-52999` | 7.5 | `com.fasterxml.jackson.core:jackson-core:2.11.2` |
| `CVE-2026-34480` | 7.5 | `org.apache.logging.log4j:log4j-core:2.11.0` |
| `CVE-2026-68494` | 7.5 | `com.fasterxml.jackson.core:jackson-core:2.11.2` |
| `CVE-2026-89425` | 7.5 | `com.fasterxml.jackson.core:jackson-core:2.11.2` |
| `CVE-2021-44832` | 6.6 | `org.apache.logging.log4j:log4j-core:2.11.0` |
| `CVE-2021-45105` | 5.9 | `org.apache.logging.log4j:log4j-core:2.11.0` |
| `CVE-2021-22569` | 5.5 | `com.google.protobuf:protobuf-java:3.4.0` |
| `CVE-2025-48924` | 5.3 | `org.apache.commons:commons-lang3:3.11` |
| `CVE-2025-68161` | 4.8 | `org.apache.logging.log4j:log4j-core:2.11.0` |
| `CVE-2023-46442` | 4.3 | `org.soot-oss:soot:4.2.1` |
| `CVE-2024-47554` | 4.3 | `commons-io:commons-io:2.8.0` |
| `CVE-2025-49128` | 4.0 | `com.fasterxml.jackson.core:jackson-core:2.11.2` |
| `CVE-2020-9488` | 3.7 | `org.apache.logging.log4j:log4j-core:2.11.0` |

</details>

### Alterações Revertidas Automaticamente (Falha de Build)
| Fix ID | Biblioteca | Alvo | Motivo |
| --- | --- | --- | --- |
| `SCA-4367929-271` | `de.tud.sse:soot-infoflow` | `2.9.0` | Validação falhou após atualizar de.tud.sse:soot-infoflow (2.7.1 -> 2.9.0). Alteração revertida automaticamente. |

<details>
<summary>Itens não aplicados / Migração manual (6)</summary>

| Fix ID | Biblioteca | Atual | Alvo | Motivo |
| --- | --- | --- | --- | --- |
| `SCA-298-413` | `junit:junit` | `4.13` | `4.13.1` | Nenhuma alteração necessária em CryptoAnalysis/pom.xml (já está na versão alvo). |
| `SCA-908-2112` | `com.fasterxml.jackson.core:jackson-databind` | `2.11.2` | `2.18.12` | Tier 3 (TIER_3_BREAKING_MINOR) acima do limite --max-tier=2. Update Advisor marcou 2.11.2 -> 2.18.12 como Breaking Update (YES). Aplicar com validação de build e revisão de API. |
| `SCA-107-290jre` | `com.google.guava:guava` | `29.0-jre` | `33.7.2-android` | Tier 4 (TIER_4_MAJOR_MIGRATION) acima do limite --max-tier=2. Salto de major version (29.0-jre -> 33.7.2-android). Requer migração planejada. |
| `SCA-163-1217` | `log4j:log4j` | `1.2.17` | `MANUAL` | Tier 5 (TIER_5_EOL_OR_RELOCATED) acima do limite --max-tier=2. Sem versão corrigida disponível nas mesmas coordenadas (latestRelease=2.0). |
| `SCA-97-168` | `org.bouncycastle:bcprov-jdk15on` | `1.68` | `MANUAL` | Tier 5 (TIER_5_EOL_OR_RELOCATED) acima do limite --max-tier=2. Sufixo jdk15on descontinuado na v1.70. Migrar para org.bouncycastle:bcprov-jdk18on:1.79+ (ou jdk15to18 para Java 8 estrito). |
| `SCA-913466-168` | `org.bouncycastle:bctls-jdk15on` | `1.68` | `1.69` | Tier 5 (TIER_5_EOL_OR_RELOCATED) acima do limite --max-tier=2. Sufixo jdk15on descontinuado na v1.70. Migrar para org.bouncycastle:bctls-jdk18on:1.79+ (ou jdk15to18 para Java 8 estrito). |

</details>
