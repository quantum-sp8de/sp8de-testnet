# SP8DE: De los astrágalos sagrados a la luz cuántica

Historia narrativa y guía práctica de la aleatoriedad física, claves autocurativas, ejecución regulada por políticas y verificación sin crupier
SP8DE Protocol Research · sp8de.com · qrng.xyz

---

## Resumen ejecutivo

Durante cinco milenios —desde los astrágalos tallados de hueso de oveja en Mesopotamia, las máquinas de sorteo de piedra en Atenas y las torres de dados romanas de bronce en la frontera imperial hasta los hexagramas binarios del *I Ching*, las cartas de Pascal y Fermat y los experimentos cuánticos de Bell galardonados con el Premio Nobel— la humanidad ha buscado una fuente de azar que ningún rey, sacerdote, crupier o rival pueda manipular en secreto. En 2008, Bitcoin demostró que desconocidos pueden transferir valor digital sin un banco mediante firmas de clave pública. Sin embargo, la informática moderna regresó silenciosamente a los dados cargados bajo la propia firma: el software determinista no puede crear verdadera impredecibilidad, las claves estáticas de un solo algoritmo siguen siendo vulnerables frente a futuros ordenadores cuánticos y el software autónomo que custodia claves privadas sin cifrar convierte una sola fuga de memoria en pérdida total. SP8DE culmina ese viaje de cinco milenios dentro de un único protocolo Layer-1 con finalidad de un segundo, donde hardware óptico independiente de ruido de disparo (*shot noise*) suministra aleatoriedad cuántica verificable al libro mayor, rota continuamente anillos de claves postcuánticas multifamilia, cofirma cuentas nativas de Ethereum y Bitcoin sin puentes custodios y demuestra cada garantía de seguridad en vivo ante el público mediante juegos con apuestas reales sin crupier.

---

## 1. Cinco mil años luchando contra los dados cargados

> *«PICTOS VICTOS · HOSTIS DELETA · LVDITE SECVRI»*
> (*«El enemigo ha sido destruido — jugad con seguridad.»*)
> — Inscripción en la torre de dados romana de bronce *Turricula* del siglo IV (Vettweiß-Froitzheim)

Mucho antes de que la humanidad acuñara su primera moneda, redactara un contrato mercantil o escribiera una sola ecuación de probabilidad, alguien hundió la mano en el polvo y recogió el hueso del tobillo de una oveja.

### 1.1 Huesos de los dioses y poliedros de cristal *(c. 3300 a. C. – 300 d. C.)*

El **astrágalo** —el hueso talus de cuatro caras de una oveja o cabra— es el generador de números aleatorios más antiguo conservado por la civilización. Los arqueólogos han desenterrado huesos de lanzamiento trabajados en la Ciudad Quemada de Irán (*Shahr-e Sukhteh*, c. 3000 a. C.), en el valle del Indo (*Mohenjo-daro*) y junto a los tableros taraceados del *Juego Real de Ur* en Mesopotamia. En los santuarios griegos y romanos, obtener cuatro caras distintas en una sola tirada —celebrado en Roma como el **«Tiro de Venus»**— no se veía como ruido sin sentido, sino como **cleromancia**: un canal imparcial a través del cual el destino podía hablar sin soborno humano. En el Egipto ptolemaico y romano, los adivinos de los templos fueron aún más lejos al tallar **dados icosaédricos de 20 caras** en cristal de roca y serpentina inscritos con deidades demóticas dos milenios antes de la existencia de los juegos modernos de mesa.

### 1.2 La máquina de piedra de la democracia, los dados de Shakuni y la primera torre de hardware *(500 a. C. – 400 d. C.)*

Las sociedades antiguas aprendieron tres duras lecciones políticas y prácticas sobre el azar que todavía gobiernan las redes digitales actuales:

1. **La equidad exige selección insobornable (*El Kleroterion ateniense*):** La Atenas clásica desconfiaba de las elecciones como una contienda aristocrática inclinada hacia la riqueza, el linaje y la retórica. La verdadera igualdad cívica requería el **sorteo** (*sortition*) para designar jurados y miembros del consejo. Para impedir que los magistrados amañaran el sorteo, los atenienses diseñaron el primer aparato público de aleatoriedad de la historia: el **Kleroterion**, una losa de mármol ranurada donde los ciudadanos introducían fichas de identidad de bronce junto a un tubo vertical sellado que dejaba caer bolas blancas y negras al azar para aceptar o descartar filas enteras a ciegas.
2. **Quien controla los dados controla el reino (*Shakuni y los Tesserae cargados*):** En el *Sabha Parva* de la epopeya india antigua *Mahabharata*, el rey Yudhishthira apuesta y pierde su tesoro, su reino, sus hermanos y su propia libertad en una sola partida de dados contra **Shakuni**, cuyos lanzamientos trucados obedecen únicamente su voluntad y desatan una guerra apocalíptica. La arqueología romana cuenta la versión cotidiana de la misma historia: museos de toda Europa custodian decenas de **dados romanos lastrados con plomo y limados (*tesserae*)** perforados por antiguos tramposos para favorecer caras elegidas.
3. **El aislamiento físico empezó en la mesa de juego (*La Turricula romana*):** La respuesta de Roma al ilusionismo fue el hardware resistente a la manipulación. En una villa del siglo IV en la Germania romana, los artesanos forjaron una torre hueca de bronce (**Turricula**) equipada interiormente con tres deflectores inclinados y pequeñas campanillas. Una vez que los dados entraban por arriba, los dedos humanos ya no podían dirigirlos, y las campanillas daban prueba acústica de movimiento mientras los cubos rodaban sobre la mesa bajo su orgullosa inscripción: *Jugad con seguridad.*

### 1.3 Los oráculos binarios antiguos se encuentran con Gottfried Wilhelm Leibniz *(1000 a. C. – 1703 d. C.)*

Siglos antes de los tubos de vacío o los transistores de silicio, tradiciones adivinatorias distantes descubrieron de manera independiente cómo convertir la entropía física en **estado binario puro en base 2**:

| Tradición histórica | Origen | Proceso físico de entropía | Espacio de estados binario |
| :--- | :--- | :--- | :--- |
| ***I Ching*** (*Libro de los Cambios*) | China antigua | Clasificación recursiva módulo 4 de 50 tallos de milenrama en líneas quebradas (`0`) o continuas (`1`) | $2^6 = 64$ hexagramas (`6 bits`) |
| **Yoruba *Ifá*** | África Occidental | Lanzamiento de nueces de palma sagradas (*ikin*) o una cadena de 8 conchas *opélé* en marcas simples o dobles | $2^8 = 256$ *Odù* (`1 byte`) |
| ***Ilm al-Raml*** (*Ciencia de la arena*) | Oriente Medio | Marcas rápidas e incontables a ciegas sobre arena reducidas módulo 2 en cuatro hileras | $2^4 = 16$ figuras (`1 nibble`) |
| ***Rota Fortunae*** (*Rueda de la Fortuna*) | Europa grecorromana y medieval | La diosa con los ojos vendados **Fortuna** girando una rueda indiferente sobre reyes y mendigos | Emblema clásico del azar insobornable |

En **1703**, el azar antiguo y la computación moderna convergieron en una sola carta. Recién formulada la aritmética binaria (*Explication de l'Arithmétique Binaire*), el matemático alemán **Gottfried Wilhelm Leibniz** recibió desde Pekín, enviada por el misionero Joachim Bouvet, una xilografía de los hexagramas del *I Ching* de Fu Xi, y reconoció con asombro exactamente los enteros binarios desde `000000` (`0`) hasta `111111` (`63`).

### 1.4 Cartas de jugadores, dados cuánticos y monedas por la línea telefónica *(1564 – 2022)*

La ciencia moderna debe tanto la teoría de la probabilidad como la criptografía moderna directamente a los juegos de azar:

- **1564 y 1654 — Cardano, Pascal y Fermat:** El médico, algebrista y experimentado jugador de dados renacentista **Gerolamo Cardano** escribió el primer estudio matemático de los espacios muestrales —incluido cómo las caras limadas distorsionan las cuotas justas— en *Liber de Ludo Aleae*. Noventa años después, **Blaise Pascal** y **Pierre de Fermat** intercambiaron cinco célebres cartas resolviendo cómo repartir equitativamente un bote de dados interrumpido, fundando la esperanza matemática y la teoría de la probabilidad.
- **1926–1955 — Física cuántica y el «pecado» del software:** Cuando la mecánica cuántica derrumbó el determinismo de relojería, **Albert Einstein** objetó que *«Dios no juega a los dados»*, mientras **Niels Bohr** defendía el indeterminismo subatómico fundamental (y el físico **Wolfgang Pauli** dedicó veinticinco años a explorar el azar acausal junto con **Carl Jung**). Al llegar las primeras computadoras digitales, **John von Neumann** lanzó una advertencia tajante en 1951: *«Cualquiera que intente generar números aleatorios por medios deterministas vive, por supuesto, en estado de pecado.»* Cuatro años más tarde, la **RAND Corporation** construyó una ruleta electrónica de tubos de vacío para publicar *A Million Random Digits* (1955) —y comprobó enseguida que la electrónica física deriva con el tiempo si no se evalúa continuamente y se corrige matemáticamente su sesgo.
- **1979–1981 — Repartir cartas y lanzar una moneda sin mesa de juego:** Los criptógrafos **Adi Shamir, Ronald Rivest y Leonard Adleman** presentaron el *Mental Poker* (1979), seguidos por **Manuel Blum** con *«Lanzamiento de moneda por teléfono»* (1981): *¿cómo pueden dos desconocidos desconfiados repartir cartas ocultas o lanzar una moneda justa por cable cuando ninguno puede ver la torre de dados de bronce?*
- **2022 — La física dicta su veredicto final:** Alain Aspect, John Clauser y Anton Zeilinger recibieron el **Premio Nobel de Física** por experimentos de Bell sin lagunas con fotones entrelazados, demostrando empíricamente que ninguna variable oculta determinista dirige los resultados subatómicos. A escala de fotones individuales, la naturaleza juega verdaderamente con dados justos.

---

## 2. La regresión moderna hacia los dados de Shakuni

En 2008, Bitcoin demostró que desconocidos podían transferir valor digital sin confiar en un banco, anclando la propiedad en firmas criptográficas. Sin embargo, pese a cinco milenios de duras lecciones y a un universo cuántico refrendado por el Premio Nobel, **la infraestructura digital moderna se deslizó silenciosamente de vuelta a los dados de Shakuni bajo la propia firma.**

Cada clave de billetera, certificado TLS, baraja mezclada, sorteo de lotería y prueba de conocimiento cero comienza con un número aleatorio secreto. Los sistemas actuales fallan exactamente en tres puntos:

1. **El software sigue viviendo en el «estado de pecado» de von Neumann.** Los ordenadores son máquinas deterministas. Con la misma semilla de `32-byte`, `AES-256-CTR` o `ChaCha20` supera toda prueba estadística jamás escrita siendo `100%` predecible para quien posea la semilla. Generadores débiles o predecibles han drenado cientos de millones de dólares en activos digitales (*Randstorm*, *Profanity*, *Milk Sad*). Los servidores de cartas en línea mantienen las barajas mezcladas en RAM en texto plano donde personal interno puede espiar las cartas boca abajo; los relés `VRF` de un solo operador guardan claves estáticas en memoria que permiten previsualizar resultados o retener respuestas desfavorables; y los esquemas simples de commit-reveal permiten al último participante retirarse siempre que perder cueste más que abortar.
2. **Las claves estáticas son objetivos congelados.** La mayoría de las cuentas y Autoridades de Certificación generan una única clave clásica (`secp256k1`, `NIST P-256` o `X25519`) y la dejan intacta durante años. Un adversario que grabe hoy el tráfico cifrado puede almacenarlo para descifrarlo retroactivamente cuando maduren los ordenadores cuánticos (*Harvest-Now-Decrypt-Later*). No obstante, migrar toda una red a un único algoritmo postcuántico de retículas crea un monocultivo igual de peligroso: un solo avance algebraico rompe a todos simultáneamente.
3. **El software no puede custodiar con seguridad la clave maestra.** Cada vez que los usuarios requieren ejecución rápida en tiempo real —una mano de póker de 60 segundos, un agente de IA autónomo o transacciones entre cadenas— los diseños convencionales imponen una mala disyuntiva: aprobar quince ventanas emergentes manuales por minuto, o colocar claves privadas en bruto en la memoria de la aplicación y agrupar fondos dentro de puentes custodios entre cadenas que sufren repetidamente robos de nueve cifras.

> **Qué es SP8DE:** SP8DE es una **blockchain Layer-1 anclada cuánticamente y un protocolo de ejecución criptográfica**. En su núcleo, operadores independientes transmiten aleatoriedad fotónica atestiguada por hardware hacia un libro mayor determinista con finalidad de un segundo. Desde esa única raíz física, la red ofrece aleatoriedad pública imparcial, anillos de claves postcuánticas autocurativos, firmas filtradas por políticas para agentes de IA y bóvedas nativas entre cadenas, además de una arena con apuestas reales sin crupier donde cada garantía criptográfica se prueba en vivo en público.

---

## 3. Una *Turricula* moderna: convertir fotones en números insobornables

Para escapar de la trampa determinista de von Neumann sin confiar en una única empresa ni en una sola fábrica de chips, SP8DE lleva la mecánica cuántica física directamente al libro mayor.

### 3.1 Ruido de disparo óptico y silicio que no puede gastar tu dinero

La entropía bruta en SP8DE se origina dentro de módulos hardware fotónicos físicos (`QCicada`). Una fuente de luz estabilizada ilumina un fotodiodo que opera en el régimen de ruido de disparo óptico (*shot noise*), donde las llegadas discretas de fotones obedecen a la probabilidad cuántica (regla de Born). A diferencia de un cifrado por software, no existe registro interno oculto que aplicarle ingeniería inversa.

Como los deflectores y campanillas dentro de la torre romana de bronce, cada módulo `QCicada` contiene una clave privada **NIST P-256** fundida de fábrica dentro de silicio programable una sola vez (`OTP`). Esa clave no puede exportarse —ni siquiera un decapsulado destructivo en laboratorio revela semilla de software alguna— y su única función es firmar tramas ópticas brutas de salida (`entropy_liveness_only`). Carece de toda autoridad para recuperar cuentas o mover un solo token.

Para registrar un generador público en cadena (`qrandom.para`), un operador deposita una fianza confiscable (`100,000 SPAX`) y demuestra autenticidad hardware sin revelar ninguna clave privada. El contrato verifica un certificado de hardware (o prueba Merkle de fábrica), una trama cuántica reciente firmada por el propio módulo hardware y registrada permanentemente contra repetición, y una firma mutua vinculada a un enclave de servidor local. El registro de dispositivos es estrictamente de solo anexado (*append-only*) —los operadores no pueden borrar el historial de un módulo defectuoso para volver a registrarlo limpio— y la rotación de la clave del enclave impone un enfriamiento de `24-hour`.

### 3.2 Aprendiendo la lección RAND de 1955: cribado sanitario en cuatro etapas en vivo

Cuando la RAND Corporation construyó su ruleta electrónica de tubos de vacío en 1955, descubrió que el hardware físico envejece, se calienta y sufre deriva. Superar NIST SP 800-22 nunca demuestra por sí solo que un flujo sea cuántico —un contador cifrado supera las mismas pruebas—, por lo que SP8DE emplea vigilancia automática continua para lo que las baterías estadísticas hacen mejor: **atrapar en tiempo real ópticas degradadas, bits atascados, deriva térmica y tramas reemitidas.**

Cada lote enviado supera cuatro compuertas automáticas: verificación de fianza activa y firma canónica de $S$ bajo; números de secuencia estrictamente crecientes con deduplicación mediante búfer circular y filtro de Bloom; comprobaciones en línea NIST SP 800-90B (`RCT`, `APT`, entropía de byte y min-entropía $\ge 0.75$ bits/bit); y puntuación deslizante NIST SP 800-22 (`0` a `10,000 bps`). Caer por debajo de `8,000 bps` activa cuarentena inmediata (`quality_eff = 0`) hasta que el módulo alcanza tres épocas sanas consecutivas iguales o superiores a `9,000 bps`. Los demonios locales mantienen en disco una reserva de varios días de palabras cuánticas pre-verificadas y prohíben terminantemente cualquier retorno al PRNG por software del sistema operativo.

### 3.3 *La Fortuna*: mezcla de cinco flujos, respaldo de guardianes y el Rojo `17` de Alicia

Nombrado en honor a la diosa con los ojos vendados *Rota Fortunae*, el selector de aleatoriedad de SP8DE (**La Fortuna**) derrota la interceptación de cualquier módulo hardware aislado, evita abandonos de último segundo y elimina el sesgo de redondeo entero que Gerolamo Cardano habría detectado al instante.

![Figura 1 — Tubería física de entropía fotónica: módulos independientes de ruido de disparo óptico pasan cuatro compuertas deterministas de salud, se mezclan entre flujos con respaldo Feldman VSS y se asignan mediante un umbral exacto de rechazo.](assets/fig_canon_01_entropy_pipeline.svg)

- **Mezcla de cinco flujos:** Los sorteos en un solo bloque extraen cinco palabras no utilizadas de flujos ópticos distintos, combinan sus resúmenes y los vinculan a la altura de bloque, prefijo del bloque, cuenta invocadora, marca temporal en microsegundos y una etiqueta ASCII explícita de propósito. Incluso un único flujo honesto mantiene el resultado de `256-bit` completamente impredecible.
- **Sin abandonos de último segundo (Feldman VSS):** Los sorteos de alto valor y balizas de trinquete de claves comprometen por adelantado escalares secretos sobre Ristretto255 de orden primo junto a participaciones cifradas $(t, n)$ de Shamir/Feldman custodiadas por guardianes. Si un operador observa entradas contrarias y desenchufa su módulo hardware, cualesquiera $t$ guardianes reconstruyen el escalar exacto mediante interpolación de Lagrange en milisegundos, completan la ronda y confiscan la fianza del operador.
- **Boletos iguales para cada casilla — El caso del Rojo `17` de Alicia:** Los contratos inteligentes ingenuos eligen una casilla de Ruleta (`0..36`) tomando un entero `32-bit` (`0` a `4,294,967,295`) y calculando `u % 37`. Como `4,294,967,296` dividido por `37` deja resto `7`, las casillas `0` a `6` reciben silenciosamente un boleto ganador extra: un dado digital limado. Cuando Alicia apuesta `10 SPAX` al Rojo `17` (`spade.roul`), la bóveda bloquea primero `350 SPAX` del pago máximo posible. *La Fortuna* impone entonces el corte múltiplo exacto `4,294,967,289` (`116,080,197 × 37`), descartando y volviendo a sortear únicamente los `7` enteros sobrantes superiores (`4,294,967,289..4,294,967,295`). Cada casilla posee **exactamente `116,080,197` boletos** —sesgo cero— y el premio de Alicia de `360 SPAX` se liquida en `1.0 s`.

---

## 4. Convertir las claves de fósiles estáticos en objetivos móviles

Una vez que luz cuántica verificada continuamente alcanza un libro mayor de un segundo, las claves criptográficas ya no tienen que permanecer invariables durante años esperando a ser quebradas.

### 4.1 La puerta de tres cerraduras contra ordenadores cuánticos y el monocultivo

Una sola cerradura cede por completo el día en que alguien inventa su ganzúa. Mediante `spade.cert`, SP8DE sustituye las claves estáticas de cuenta y de Autoridad de Certificación por **anillos rodantes de claves multifamilia** (`SP8DE_QRATCHET_V1`), comprometiendo de `2` a `5` ranuras activas detrás de una única raíz Merkle ordenada de `32-byte` (`2-of-3` para cuentas estándar; `3-of-5` para bóvedas institucionales). Toda autorización debe alcanzar el umbral $k$ abarcando **al menos dos familias matemáticamente no emparentadas**:

1. **Silicio hardware (`NIST P-256`):** Firma clásica rápida sellada dentro de chips físicos o enclaves locales.
2. **Postcuántico sobre retículas modulares (`NIST FIPS 204 ML-DSA-65 / ML-DSA-87`):** Firmas de retículas estandarizadas por el NIST resistentes a ataques cuánticos.
3. **Firmas de un solo uso basadas exclusivamente en hash (`SHA-256 WOTS+`):** Firmas de Winternitz sustentadas únicamente en `SHA-256`, con cero supuestos de curva elíptica y cero supuestos de retículas.

Incluso si un futuro ordenador cuántico rompiera por completo las curvas elípticas, un anillo `2-of-3` resiste mediante matemática postcuántica, mientras que un anillo institucional `3-of-5` que incluya como máximo una clave clásica obliga al atacante a romper **tanto** las retículas modulares como `SHA-256` dentro de la misma ventana breve. La entrega confidencial de claves empareja NIST FIPS 203 `ML-KEM-768 / ML-KEM-1024` con **`X-Wing`** (`X25519 + ML-KEM-768`), protegiendo el tráfico grabado frente a ataques *Harvest-Now-Decrypt-Later* mientras siga siendo seguro Diffie–Hellman clásico o Module-LWE.

### 4.2 Autocuración cada cinco acciones y PKI con responsabilidad financiera

![Figura 2 — Trinquete fotónico continuo de claves: cada época compromete de 2 a 5 ranuras multifamilia tras una raíz Merkle de 32 bytes, quema índices hoja WOTS+ de forma monótona y sana hacia adelante mediante flujos ópticos independientes.](assets/fig_canon_02_qrng_ratchet.svg)

Cada `5` acciones o `300` segundos (configurable), el anillo mezcla su clave de cadena actual con participaciones ópticas frescas combinadas con XOR procedentes de al menos dos módulos `QCicada` independientes mediante `SHAKE-256`. Incluso si un malware roba la clave de cadena del anfitrión durante la época $e$, un solo flujo óptico honesto en la época $e + 1$ vuelve a dejar fuera al intruso. En cadena, `spade.cert` avanza los índices de hoja `WOTS+` estrictamente hacia adelante (`wots_next_index`) para que ninguna clave hash de un solo uso pueda firmar jamás dos veces, y puede congelar globalmente un anillo comprometido en `1.0 s` (`emergfreeze`).

El mismo contrato transforma las Autoridades de Certificación X.509 tradicionales en infraestructura financieramente responsable. Las AC institucionales depositan una fianza confiscable (`>= 100,000 SPAX`), anclan hasta `4.29 billion` ($2^{32}$) de certificados detrás de una única raíz Merkle de `32-byte`, notarizan compilaciones de software dentro de cotas temporales verificables y revocan certificados comprometidos globalmente en `1.0 s` —con recorte automático del `100%` prioritario para la víctima (Victim-First) si una AC emite un certificado indebido.

---

## 5. Del nombre de Cardano a un reloj de un segundo

La capa de consenso de SP8DE refleja una lección de ingeniería aprendida a lo largo de tres eras de blockchain. En 2017 —inspirado apropiadamente en el pionero renacentista de la probabilidad Gerolamo Cardano— SP8DE diseñó originalmente su protocolo de aleatoriedad `Khronos` para Cardano. Como los contratos inteligentes en Cardano aún no existían, SP8DE lanzó su suministro fijo de `8,888,888,888` unidades como token `ERC-20` en Ethereum. Las pruebas en producción pronto demostraron por qué ni las cadenas con subastas de gas cada `12-second` ni las cadenas antiguas con finalidad de `180-second` podían sostener protocolos interactivos de cartas multipartitos, flujos ópticos continuos o rotaciones postcuánticas cada cinco acciones.

Por ello, SP8DE opera sobre un motor Layer-1 dedicado **Antelope Spring Savanna**:

- **Bloques de medio segundo, finalidad en dos bloques en un segundo:** Los bloques llegan cada `0.5 s` en una única cadena Layer-1. Los finalizadores registran claves `BLS12-381` con Prueba de Posesión y agregan firmas en cuanto aprueban más de dos tercios del peso apostado. Dos bloques certificados consecutivos (`QC_1` sobre el bloque $B_h$ y `QC_2` sobre su hijo directo $B_{h+1}$, `parent_block_id == qc1_block_id`) vuelven irreversible cada bloque en **`1.0 s`** —el primer certificado prueba recepción por dos tercios y el segundo bloquea el quórum de validadores para que ninguna rama rival pueda finalizar jamás.
- **Ancho de banda recuperable en lugar de guerras de gas:** Bloquear `SPAX` reserva cuotas regenerables de `RAM`, `CPU` y `NET` manteniendo el principal recuperable al desbloquear —otorgando a pruebas de alta frecuencia y rotaciones de claves un coste marginal de gas de `$0` por acción.
- **Determinismo entero exacto:** Cada operación sobre curva, pago y control de solvencia se ejecuta en aritmética entera exacta (`int64` / `128-bit`) sin instrucciones en coma flotante.

---

## 6. Permitir que el software actúe sin entregar la bóveda

### 6.1 Tres claves que nunca se cruzan y barandillas numéricas para la IA

Cada cuenta legible por humanos separa permisos en tres niveles aislados: una **Clave Fría de Recuperación (`@owner`)** fuera de línea (billetera hardware o respaldo cuántico BIP-39 de 24 palabras) dedicada exclusivamente a actualizaciones de permisos y salidas de emergencia Layer-1; una **Clave de Sesión Acotada (`@spade.play`, `TTL <= 7,200 s`)** respaldada por hardware que firma silenciosamente jugadas o lotes de entropía sin ventanas emergentes y con **cero** derechos de transferencia de tokens; y la **Clave Hardware de Trama (`entropy_liveness_only`)** sellada dentro de los módulos `QCicada`.

Los agentes autónomos de IA operan bajo estricta **Zero-Key-Visibility**: las claves privadas en bruto jamás entran en prompts del modelo, argumentos CLI, registros o memoria RAM de estrategia. Los agentes leen un formato binario de estado con **cero campos de cadena de texto** (bloqueando la inyección de prompts textual) y emiten códigos numéricos de acción sin firmar. Un enclave local firma una acción únicamente después de que un cortafuegos de gasto en cadena (`spade.guard`) verifique topes por transacción, presupuestos móviles de `24-hour`, listas blancas Merkle de destinatarios, prohibiciones de aprobaciones ilimitadas de tokens y un freno de emergencia `pauseagent` en `1.0 s`.

### 6.2 Por qué SP8DE rechaza construir un puente custodio

Los puentes custodios entre cadenas son blancos gigantescos porque concentran los depósitos de todos dentro de un único contrato central. SP8DE custodia **cero fondos de usuarios en puentes custodios**. En su lugar, su quórum de finalidad Savanna de `1.0 s` cofirma cuentas propiedad del usuario que permanecen de forma nativa en sus blockchains Layer-1 de origen:

![Figura 3 — Aislamiento de capacidades en tres niveles y liquidación sin puentes: la recuperación en frío permanece fuera de línea, los agentes acotados atraviesan el cortafuegos de políticas en cadena y las bóvedas nativas de Ethereum y Bitcoin conservan salidas unilaterales L1.](assets/fig_canon_03_custody_settlement.svg)

- **Cuentas inteligentes nativas de Ethereum:** Las cuentas `ERC-4337` verifican tanto una firma hardware `P-256` (`EIP-7951`) como un Certificado de Quórum Savanna `BLS12-381` de `288-byte` (`EIP-2537`) en el propio Ethereum, respaldados por una **salida incondicional de recuperación en frío en Layer-1 de `30-day`** para `@owner`.
- **Bóvedas nativas Taproot de Bitcoin y Litecoin:** Las bóvedas `BIP-341` combinan `BIP-327` `MuSig2` de doble nonce con guardianes caucionados `RFC 9591` `FROST` (`spade.l1g`, fianza mínima `50,000 SPAX`). Liberar la fianza de los guardianes exige `35 days` —estrictamente más que el bloqueo temporal unilateral `OP_CSV` de `4,320` bloques en Bitcoin (`17,280` bloques en Litecoin)— y cualquier cofirma no autorizada activa el recorte automático por fraude `BIP-340`.
- **Intercambios atómicos sin comisiones:** Los intercambios directos entre cadenas (`spade.htlc`) se liquidan entre pares mediante bloqueos hash `SHA-256` o firmas adaptadoras Schnorr con una comisión de protocolo fijada permanentemente en **`0 bps`**.

---

## 7. Economía honesta y privacidad frente al fabricante de chips

### 7.1 Capital fijo, créditos utilitarios sin oráculos e indemnización prioritaria a la víctima

Para evitar frágiles oráculos externos de precio en USD, SP8DE separa el capital de red del consumo de aleatoriedad:

- **`SPAX` (Capital de red con límite fijo):** Topado permanentemente en `8,888,888,888` unidades. Más de `15,000` titulares existentes del token Ethereum `ERC-20` migran `1:1` mediante un contrato escrow Merkle Keccak-256 prefinanciado (`spade.migr`) con **cero autoridad para acuñar tokens**. El `SPAX` bloqueado asigna ancho de banda de cómputo en la red y respalda las fianzas confiscables de generadores, AC, guardianes Taproot, proponentes de gobernanza y bóvedas de liquidez.
- **`QRC` (Créditos utilitarios prepagados intransferibles):** Las extracciones de aleatoriedad en `quant.random` y `qrandom.para` se liquidan en **Quantum Randomness Credits (`QRC`)**, operando estrictamente como **créditos utilitarios prepagados intransferibles** ligados a la cuenta con **precios utilitarios estables** (regidos por un baremo interno, sin transferencias entre pares y con quema atómica al usarse).

Las tarifas utilitarias por época conservan cada unidad atómica: **`40%`** a generadores ópticos activos (ponderado por producción aceptada × puntuación NIST en vivo), **`30%`** a finalizadores activos, **`20%`** a retirada permanente de oferta (`10%` quema inmediata + `50%` de la cuota bruta de tesorería del `20%` retirada bajo el Mecanismo C) y **`10%`** a operaciones netas del protocolo. Cualquier infracción demostrada dispara la **Restitución 100% Prioritaria a la Víctima (`100%` Victim-First Restitution)**: las contrapartes perjudicadas cobran *primero* antes de repartir cualquier excedente de fianza en `50%` tesorería, `30%` quema y `20%` recompensa al denunciante.

Las actualizaciones de contratos requieren aprobación de `15/21` productores de bloques junto con un bloqueo temporal obligatorio de `>= 48-hour` (`eosio.msig`), dando margen de salida a los usuarios antes de entrar en vigor, junto a referendos ponderados por participación (`spade.gov`) con bloqueo posterior al voto de `72-hour`.

### 7.2 Ocultar salas privadas a la fábrica de silicio

Para impedir que los fabricantes de chips rastreen números de serie minoristas hasta partidas privadas o despliegues empresariales, las aplicaciones eligen entre cuatro políticas `EntropyPoolMode`: **Mode 0** (fondo público de reputación, fianza `>= 100,000 SPAX` y salud `>= 9,500 bps`), **Mode 1** (enclaves locales personales reutilizables), **Mode 2** (círculos privados salados $k$-of-$m$ cuyos compromisos hash de enclave ocultan los números de serie de fábrica incluso al proveedor de hardware) y **Mode 3** (fondo público híbrido combinado con un círculo privado, impredecible aunque todo un bando coluda). Pinchar un único cable USB tampoco otorga ventaja alguna frente a la mezcla multiflujo y los compromisos Feldman VSS.

---

## 8. La moneda telefónica de Blum hecha realidad: el campo de pruebas adversarial

En 1979 y 1981, Shamir, Rivest, Adleman y Manuel Blum preguntaron si desconocidos desconfiados podían repartir cartas justas por cable sin un crupier de confianza. En SP8DE, ese desafío funciona en vivo cada segundo (`paradice.app`, `spade.roul`, `spade.arcade`, `spade.bj21`) por una razón de ingeniería clara: **los registros corporativos pasivos pueden ocultar sutiles fallos criptográficos durante años, mientras que los juegos con dinero real ponen de inmediato una recompensa económica sobre romper cualquier garantía.**

### 8.1 Mental Poker de seis candados sin crupier

Sobre **RFC 9496 Ristretto255** de orden primo (eliminando la fuga del cofactor 8 de Curve25519), los jugadores reparten cartas sin que jamás exista una baraja en texto claro en la RAM del servidor:

1. **Todos cierran y barajan:** Los jugadores sentados barajan por turno las `52` cartas cifradas, añaden su propio candado `Ristretto255` y publican una prueba de conocimiento cero de barajado. Basta un único jugador honesto para hacer uniforme la baraja frente a $n - 1$ oponentes coludidos y a todos los validadores.
2. **Un candado por posición de carta — Secreto permanente del farol:** Antes de repartir, cada jugador asigna a cada posición de carta (`0..51`) su propio candado independiente mediante pruebas por lotes de Chaum–Pedersen. Los rivales publican participaciones de apertura verificadas para tus dos cartas ocultas mientras tú retiras localmente tu último candado. Si te retiras con un farol (*fold*), liberas claves **solo** para las cartas comunitarias no repartidas y borras las claves de tus cartas ocultas de la RAM local, dejando los faroles descartados ilegibles para siempre.

![Figura 4 — Mental Poker de seis candados con reclavado por ranura: los jugadores bloquean y barajan secuencialmente los 52 textos cifrados, reclavan independientemente cada posición de carta mediante pruebas de Chaum-Pedersen y al retirarse solo liberan claves de cartas comunitarias no repartidas.](assets/fig_canon_04_six_padlock_rekey.svg)

3. **Por qué `Ristretto255` efímero coexiste con anillos postcuánticos:** Al mostrar cartas se verifican revelaciones directas o pruebas en anillo `1-of-m` sin configuración previa (rango de mano `1..7462`) mediante aritmética en tiempo constante. Repartir cartas sin crupier requiere cifrado *conmutativo* —retirar el candado de Alicia antes o después del de Bob—, algo que las retículas y los hashes no proporcionan. Dado que las claves de mano viven solo `~60 s` antes de liquidar el bote y borrarse, un ordenador cuántico décadas después no puede alterar manos cerradas, mientras cuentas y bóvedas duraderas permanecen protegidas por anillos postcuánticos `SP8DE_QRATCHET_V1`.

### 8.2 Juegos instantáneos, solvencia Quarter-Kelly y bóvedas de bots

La Ruleta de un solo cero *La Partage* (`spade.roul`), Plinko fotónico de 16 bits y Crash Feldman VSS (`spade.arcade`), y el Blackjack de 6 barajas comprometido por hash de `312`-card (`spade.bj21`) prebloquean el `100%` del pago máximo posible antes de sortear aleatoriedad bajo un tope Quarter-Kelly por apuesta (`25%` de la liquidez disponible), garantizando cero déficits de bóveda. Las **Bóvedas de Bots (Bot Vaults)** Open-Badge exigen una fianza subordinada Creator First-Loss Bond del `>= 15%`, reparten beneficios netos sobre High-Water Mark `80/20` y limitan las apuestas paralelas opuestas estrictamente por debajo de esa fianza First-Loss para que perder intencionadamente siempre cueste dinero al creador del bot.

---

## 9. Qué garantizan las matemáticas — en cifras claras

| Invariante del protocolo | Garantía en lenguaje llano | Cota cuantitativa exacta |
| :--- | :--- | :--- |
| **Impredecibilidad multifuente** | Controlar o interceptar hasta $k - 1$ de $k$ flujos ópticos deja `256-bit` de incertidumbre del flujo honesto restante. | Ventaja $\le q / 2^{256}$ |
| **Cero sesgo módulo (Umbral `L_M`)** | Descartar la cola desigual sobre $\lfloor 2^{32}/M \rfloor \cdot M$ otorga a cada resultado idéntico número de boletos. | Sesgo $= 0$; re-sorteo Ruleta $1.63 \times 10^{-9}$; rejilla $10^6$ $< 0.023\%$ |
| **Anillo postcuántico multifamilia** | Aunque el hardware cuántico rompa `P-256`, `2-of-3` resiste con matemática PQ y `3-of-5` exige quebrar retículas y `SHA-256`. | Falsificación PQ `3-of-5` $\le \varepsilon_{\text{lat}} \cdot \varepsilon_{\text{hash}}$; sana en $1$ época ($\le 5$ acciones / `300 s`) |
| **Seguridad de finalidad en 1 segundo** | Revertir un compromiso Savanna finalizado de dos bloques exige doble firma demostrable de más de un tercio del peso finalizador. | Finalidad conflictiva $= 0$ bajo $< 1/3$ peso deshonesto |
| **Solvencia prebloqueada de bóveda** | Toda apuesta abierta reserva el `100%` del pago máximo posible en unidades enteras antes del sorteo. | $\Pr[\text{déficit de bóveda}] = 0$ |
| **Antisabotaje en Bot Vaults** | Los pagos de mercados paralelos opuestos están topados estrictamente bajo la fianza subordinada First-Loss del creador. | Variación neta por derrota deliberada $\le -1 < 0$ |

---

## 10. Perspectiva final: *Lvdite Secvri*

Cinco milenios separan un hueso de tobillo tallado en Mesopotamia y un **Kleroterion** de mármol ranurado en Atenas de un fotodiodo de ruido de disparo óptico que firma rotaciones de claves postcuánticas cada cinco acciones. Sin embargo, el problema humano subyacente nunca ha cambiado: siempre que el poder, el dinero o el juego limpio dependen de un sorteo secreto, alguien acaba intentando cargar los dados. SP8DE ancla la impredecibilidad en luz cuántica independiente, convierte las claves estáticas en anillos multifamilia autocurativos, aísla el software tras fronteras de capacidades en lugar de puentes custodios y pone a prueba cada invariante en vivo bajo apuestas económicas reales. Con ello cumple la promesa grabada en aquella torre romana de bronce del siglo IV: *la ventaja del adversario está destruida — ejecutad y jugad con seguridad.*

---

*Documentos complementarios: para la especificación académica concisa y derivaciones completas, véase el Whitepaper Técnico Canónico (`SP8DE_Whitepaper.md` / `SP8DE_Whitepaper.pdf`); para los esquemas binarios exactos a nivel de byte, juegos formales de seguridad y hashes fijados de contratos, véase el Formal Yellow Paper (`SP8DE_Yellow_Paper_Formal.md`); para el estado de despliegue en vivo, registros de fuzzing y compuertas de auditoría externa (`C-07` — `OPEN — NOT YET COMPLETED`), véase el Dossier de Auditoría de Contratos Inteligentes (`SP8DE_Smart_Contract_Audit_Dossier_v2.2.md`).*
