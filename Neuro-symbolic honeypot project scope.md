## PROJECT #2: NEURO-SYMBOLIC HONEYPOT + GRANULAR REASONING (The Defender)

### 1. Concept & Novelty
**The Problem:** Traditional honeypots are "dumb"—they emulate services but have limited ability to reason about attacker intent, uncertainty, or strategic behavior.

**The Solution:** Build an adaptive **neuro-symbolic honeypot** combining:
- A **Knowledge Graph** based on MITRE ATT&CK.
- A **Small Language Model (SLM)** for behavioral reasoning.
- **Granular Computing (Rough/Fuzzy Sets)** for representing and handling uncertain attacker behavior.

The system:
- Classifies attacker commands in real time.
- Converts observations into **behavioral information granules**.
- Uses Rough/Fuzzy Set reasoning to distinguish **certain, possible, and ambiguous** TTP assignments.
- Queries the knowledge graph to map behavior to specific TTPs.
- Dynamically generates deceptive responses to waste attacker time and gather intelligence.

**Core Research Question:**  
Can granular reasoning improve uncertain attacker-behavior/TTP classification and adaptive deception in a neuro-symbolic honeypot?

**Why it is Research-Grade:**
- Combines **neuro-symbolic AI, knowledge graphs, and Granular Computing** in a cybersecurity setting.
- Treats attacker behavior as uncertain information rather than forcing every observation into a single deterministic class.
- Enables controlled comparison between SLM-only, KG-based, and granular neuro-symbolic approaches.
- The project can produce both a practical security system and an experimentally testable research contribution.

### 2. Tech Stack & Tools
- **Honeypot Base:** Python (custom sockets) or Cowrie (SSH/Telnet).
- **Knowledge Graph:** Neo4j or JSON-LD for local use.
- **Data Source:** MITRE ATT&CK STIX data.
- **Granular Computing:** Rough Set / Fuzzy Set algorithms implemented in Python.
- **Language Model:** Ollama + Mistral 7B or Llama 3.2 3B.
- **Semantic Layer:** `all-MiniLM-L6-v2` or similar local embedding model.
- **Orchestration:** Python, Transformers, Py2neo/Neo4j driver, socket programming.

### 3. Implementation Plan (10 Weeks)

#### Phase 1: Knowledge Graph Construction (Weeks 1–3)
- [ ] **Task 1.1:** Parse the MITRE ATT&CK Framework.
  - Download the STIX 2.1 bundle.
  - Extract relationships: *Technique → Mitigation, Technique → Tactic, Procedure → Software*.
- [ ] **Task 1.2:** Build the Graph.
  - Load parsed data into Neo4j.
  - Create Cypher queries for relevant attacker behaviors and TTPs.
- [ ] **Task 1.3:** Add semantic search.
  - Generate embeddings for techniques/procedures.
  - Enable semantic retrieval from the knowledge graph.

#### Phase 2: Granular Reasoning Layer (Weeks 4–5)
- [ ] **Task 2.1:** Collect and represent attacker observations.
  - Commands, sequences, arguments, files accessed, and other behavioral features.
- [ ] **Task 2.2:** Construct behavioral granules.
  - Group observations into information/equivalence classes representing similar behaviors.
- [ ] **Task 2.3:** Apply Rough/Fuzzy Set reasoning.
  - **Lower approximation:** behaviors confidently associated with a TTP.
  - **Upper approximation:** behaviors potentially associated with a TTP.
  - **Boundary region:** ambiguous/uncertain behaviors.
- [ ] **Task 2.4:** Investigate attribute reduction.
  - Identify minimal feature subsets/reducts needed for reliable TTP discrimination.

#### Phase 3: Neuro-Symbolic Reasoning Engine (Weeks 6–7)
- [ ] **Task 3.1:** Log Parser.
  - Intercept commands sent to the honeypot.
- [ ] **Task 3.2:** SLM Reasoner.
  - Use the SLM to interpret attacker behavior and propose candidate TTPs.
- [ ] **Task 3.3:** Granular + KG reasoning.
  - Combine granular uncertainty with MITRE ATT&CK evidence.
  - Resolve candidate TTPs using symbolic knowledge.
- [ ] **Task 3.4:** Adaptive Response Generation.
  - Generate deceptive responses based on the inferred attacker objective.
  - Example: `sudo -l` → fake privileged configuration designed to encourage further interaction.

#### Phase 4: Deployment & Evaluation (Weeks 8–10)
- [ ] **Task 4.1:** Deploy on a controlled VM network or controlled external environment.
- [ ] **Task 4.2:** Establish a **static/dumb honeypot baseline**.
- [ ] **Task 4.3:** Compare:
  - SLM-only
  - SLM + Knowledge Graph
  - Rough/Fuzzy + Knowledge Graph
  - Full Granular Neuro-Symbolic system
- [ ] **Task 4.4:** Evaluate:
  - **TTP classification accuracy**
  - **Uncertainty / ambiguity handling**
  - **Attacker dwell time**
  - **Intelligence yield**
  - **TTPs captured per session**
  - **Response latency**
  - **Computational overhead**

### 4. Research Output

The primary contribution is an **adaptive neuro-symbolic honeypot in which Granular Computing provides an explicit mechanism for reasoning over uncertain attacker behavior**.

The project also serves as the **Granular Computing course project**, using Rough/Fuzzy Sets as a substantive part of the system rather than as an isolated coursework component.

**SOP Hook:**  
*"I developed a neuro-symbolic honeypot that combines MITRE ATT&CK knowledge, local language-model reasoning, and granular representations of uncertain attacker behavior to enable adaptive deception."*

—
                 ATTACKER
                    │
                    ▼
             Honeypot Sensor
                    │
                    ▼
          Behavioral Features
                    │
                    ▼
       ┌────────────────────────┐
       │    ROUGH-SET LAYER     │
       │                        │
       │ Equivalence Classes    │
       │ Lower / Upper Regions  │
       │ Boundary / Uncertainty │
       │ Reduct / Feature       │
       │ Reduction              │
       └───────────┬────────────┘
                   │
                   ▼
            Candidate TTPs
                   │
                   ▼
        MITRE ATT&CK Knowledge Graph
                   │
                   ▼
                SLM
                   │
                   ▼
          Strategic Response
                   │
                   ▼
           Deceptive Honeypot

