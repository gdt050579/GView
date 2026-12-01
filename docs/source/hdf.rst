Hybrid Disclosure Framework (HDF)
=================================

The Hybrid Disclosure Framework drives an analysis as a *disclosure process*: GView (the tool *T*) discloses ground
assertions about the analysed artifact, a rule set derives new assertions (and how certain they are) and offers
the actions that make sense next, the analyst selects one, its execution discloses more, and so on until the
verdict is conclusive and settled, the analyst stops, nothing is selectable, or another stopping policy applies. The
*verdict* draws the outcome from what was learned (``Malicious``, ``Benign`` or ``Inconclusive``) and an explanation shows
*why*: the clauses of the label that holds and the verdict assertions that satisfy them with their certainty, their
derivation trees down to what the plugins observed (with the strength of every rule and the certainty of every premise),
the provenance of the deciding subject and the trace of the executed actions (or, for ``Inconclusive``, which clause
failed, which labels conflict, or which candidate outcome was still provisional and which actions were not executed).

::

   (X, H) --disclosure process--> (K_n, tau_X) --verdict--> (outcome, explanation)

* ``X`` is the input subject (the file opened in a top-level window); every object extracted from it (an archive member,
  a connection of a capture, a selected range) is a *subject* of the same disclosure session.
* ``H = (R, A, V)`` is the specification in ``HDF.json``: assertion rules ``R`` (each with a strength), action rules ``A``
  and verdict predicates ``V``. The uncertainty domain is not part of it: the framework fixes it (max-min).
* ``K_i = (Gamma_i, mu_i)`` is the knowledge state: a set of ground assertions such as ``IsPE(sample.exe)`` together with
  the certainty ``mu_i(gamma)`` in ``[0, 1]`` of each of them; ``tau_X`` is the trace of transitions ``K_i --beta_i--> K_i+1``.
  Each transition keeps its step record: the selected action, its status, and every assertion the execution returned with
  the base certainty it was reported at (also the assertions that were already known).

The implementation lives in ``GViewCore/src/HDF`` (namespace ``GView::HDF``); its formal reading, the data structures and
the algorithms are described in ``plans/HDF_IMPLEMENTATION.md``.

Concepts
--------

Vocabulary
   Many-sorted: every argument has a *sort*. Built-in sorts: ``Subject``, ``String``, ``Int``, ``Real``, ``Bool`` and
   ``URL`` (a ``String`` kind). Domain sorts (``"kind": "String"`` etc.) can be added. A *predicate* ``p : s1 x .. x sk``
   names a kind of assertion, an *action* ``a : s1 x .. x sk`` a tool operation the analyst can select.

Built-ins
   ``ExtractedFrom(y, x)``, ``HasName(x, name)``, ``HasContent(x)``, ``HasOffset(x, offset)``, ``HasSize(x, size)`` are
   asserted by the engine for every subject. The action ``ReanalyzeSelection(x)`` (rule ``HasContent(x) ||- ReanalyzeSelection(x)``)
   is what *Enter / open selection* does in the Buffer, Text and Dissasm viewers. For every non-repeatable action ``a`` the
   engine adds the completion predicate ``Done_a`` with the same arity.

Rules
   Positive, safe Horn rules over literals ``Name(t1, .., tk)`` where a term is a variable (an identifier), a string
   (``"..."``), a number or ``true``/``false``. Every variable of the head must occur in the body. Joins across subjects are
   allowed: ``ExtractedFrom(y, x), IsPE(y) |- ContainsExecutable(x)``. An assertion rule may carry a ``strength`` in
   ``(0, 1]`` (``|-_0.75``; 1 when absent): it does not change whether the rule applies, only how certain its head is.
   Action rules have no strength.

Certainty
   Every assertion carries a certainty in ``[0, 1]``: what a plugin discloses has the certainty it reports (1 when it reports
   none: its *base certainty*; the built-in provenance and completion assertions are always at 1), and a rule-derived
   assertion gets ``w (x) mu(premise_1) (x) .. (x) mu(premise_n) = min(w, mu(premise_1), .., mu(premise_n))``: a derivation is
   as certain as its weakest ingredient. When the same assertion is reached in several ways the strongest derivation wins
   (maximum), and that derivation is the one the explanation shows. The uncertainty domain is fixed (``D_min``: combination
   by maximum, composition by minimum); a specification declares only the strengths of its rules. Evidence does not
   accumulate: two rules of strength 0.6 that derive the same assertion give it 0.6, so a combination of indicators that
   should count for more needs its own rule with all of them as premises. Certainty only grows; evidence against a conclusion is collected under a
   predicate of its own (``HasBenignity`` is not a low ``HasMaliciousness``). The views print ``@ 0.75`` after an
   assertion whose certainty is below 1.

Actions
   ``Enabled(Gamma)`` are the ground actions produced by the action rules; ``Completed(Gamma)`` the non-repeatable ones whose
   ``Done_a`` is already known; the analyst chooses from ``Selectable = Enabled \ Completed``. ``Done_a`` is added only when
   the execution succeeds: a failed or cancelled execution is recorded in the trace and the action stays selectable.

Verdict predicates and the verdict
   Verdict predicates ``V`` have the arity ``Subject`` (``HasMaliciousness(x)``, ``HasBenignity(x)``); they are the only
   predicates the verdict reads, and what it reads is the certainty of the verdict assertion: a verdict rule
   ``..., UsesNetworkAPIs(x) |-_0.75 HasMaliciousness(x)`` derives ``HasMaliciousness(s5) @ 0.75``. Rules never compare
   certainties and the core never reads a threshold. The outcome set is ``Omega = Omega_c u {Inconclusive}``: ``HDF.json``
   declares only the conclusive labels ``Omega_c``, each with a *condition* that is a conjunction of clauses over the
   certainty of the verdict assertions of one subject ``Y``:

   * presence ``V(Y) present and mu(V(Y)) OP t`` and absence ``no V(Y) present with mu(V(Y)) OP t``, ``OP`` in ``>=``,
     ``>``, ``<=``, ``<``. An absence clause also holds when ``V(Y)`` is absent (absent is not "present at certainty 0").
     Absence is evaluated by the verdict on ``K_n`` (it is not negation in the rules).
   * There is one assertion per verdict predicate and subject: the uncertainty model has already aggregated every derivation
     of ``V(Y)`` into ``mu(V(Y))``, so the verdict has nothing left to combine.
   * ``label(Y)``: exactly one label holds: that label; no label holds: ``Inconclusive`` (no label satisfied); more than
     one: ``Inconclusive`` (conflict). Labels are evaluated in declaration order; there is no priority order.
   * Across the provenance tree of ``X`` (``X`` and every subject extracted from it): a label with ``"propagate": true``
     (``Malicious``) holds for ``X`` when it holds for any subject; a non-propagating label (``Benign``) holds for ``X`` when
     ``label(X)`` is that label and no propagating label holds anywhere. Maliciousness propagates upward, benignity never.
     ``"aggregation": "strict"`` also requires the absence clauses of a non-propagating label to hold for every extracted
     subject (``HasMaliciousness > 0.30`` on any of them blocks ``Benign``). The label read for ``X`` this way is the
     *candidate outcome*.
   * Every label declares when the candidate outcome is *settled*: ``"settle": "immediate"`` (default) or ``"exhaustion"``.
     An ``exhaustion`` label is settled only once the exploration is *exhausted*: no non-repeatable action is selectable
     that a tool can execute (the repeatable ones, such as ``ReanalyzeSelection``, do not count, since they stay selectable
     for ever; nor do the actions no executor can run, shown as "no tool can execute it", e.g. an action no plugin
     implements or one that needs the window of a subject that was closed: they could never complete). Absence
     clauses read the current knowledge, so a non-repeatable action may still disclose the evidence they exclude:
     ``Benign`` (``no HasMaliciousness > 0.30``) settles at exhaustion, ``Malicious`` immediately.
   * The outcome is the candidate when it is settled and ``Inconclusive`` otherwise: a candidate that is not settled is
     *provisional*, and the report then names it, the condition it satisfied and the non-repeatable actions not executed.

   ``Inconclusive`` is added by the framework: it cannot be declared and has no condition; ``inconclusive_alias`` only
   changes its display name. By default the process stops as soon as the verdict is conclusive *and settled*
   (``stopping.policy = conclusive``); a derived verdict assertion alone never stops it, a provisional candidate does not
   stop it, and a conflict is not a stop. An analysis stopped (by the analyst or by ``max_steps``) while ``Benign`` is
   provisional ends ``Inconclusive``. When nothing is selectable the loop over the actions has ended: the report gives ``no selectable actions``
   as the stop reason, although the session still accepts what the plugins disclose outside the actions (an item opened by
   hand, a plugin command).

``HDF.json``
------------

``HDF.json`` is loaded from the current folder, then from the folder of the executable (``[HDF] SpecificationFile`` in
``gview.ini``). A broken or stale file never stops GView: the problems are logged and the parts that load are used.
JSON does not allow comments; use ``"description"`` keys (they are ignored).

.. code-block:: json

   {
     "sorts":      [ { "name": "Domain", "kind": "String", "generator": [ "Manual" ] } ],
     "predicates": [ { "name": "IsPE", "arity": [ { "name": "x", "sort": "Subject" } ],
                       "denotation": "{x} is a PE file", "generator": [ "Plugin:PE" ] } ],
     "actions":    [ { "name": "CheckConnections", "arity": [ { "name": "x", "sort": "Subject" } ],
                       "denotation": "Identify the connections in {x}", "repeatable": false, "generator": [ "Plugin:PCAP" ] } ],
     "verdicts":   [ "HasMaliciousness", "HasBenignity" ],
     "assertion_rules": [ { "name": "InjectionFromImports", "body": [ "ImportsProcessInjectionAPIs(x, count, sample)" ],
                            "head": "IndicatesInjection(x)", "explanation": "..." },
                          { "name": "SuspiciousInjection", "body": [ "IndicatesInjection(x)" ],
                            "head": "HasMaliciousness(x)", "strength": 0.60 } ],
     "action_rules":    [ { "name": "ConnectionsOfCapture", "body": [ "IsPCAP(x)" ], "head": "CheckConnections(x)" } ],
     "verdict": {
       "outcomes": [ "Malicious", "Benign" ],
       "inconclusive_alias": "Unknown",
       "labels": [
         { "outcome": "Malicious", "propagate": true, "settle": "immediate",
           "clauses": [ { "present": "HasMaliciousness", "op": ">=", "value": 0.70 },
                        { "absent":  "HasBenignity",     "op": ">=", "value": 0.70 } ] },
         { "outcome": "Benign", "propagate": false, "settle": "exhaustion",
           "clauses": [ { "present": "HasBenignity",     "op": ">=", "value": 0.70 },
                        { "absent":  "HasMaliciousness", "op": ">",  "value": 0.30 } ] } ],
       "aggregation": "default" },
     "stopping": { "policy": "conclusive", "max_steps": 0 }
   }

``verdict.outcomes`` must not contain ``Inconclusive`` (in any case) and a label condition cannot name it;
the keys of the earlier interpretation and stopping schema (including ``combination``) are rejected with a pointer to
the new keys, and so is the section's earlier name ``interpretation`` (the HDF chapter renamed the interpretation to the
verdict; the content is the same, move it under ``verdict``). Every clause names a verdict predicate with exactly one of ``present``/``absent``; ``settle`` is
``immediate`` or ``exhaustion``. ``strength`` must be a number in ``(0, 1]``; the ``support`` section of an earlier
schema (the propagation profile) is rejected. ``stopping.policy`` is ``conclusive`` (default: stop when the
verdict is conclusive, i.e. the candidate outcome is settled), ``manual`` (only the analyst stops) or ``exhaustive``
(freeze the session once the exploration is exhausted); ``max_steps > 0`` stops after that many executed actions whatever
the policy.

``denotation`` is the human reading of an assertion or action: ``{name}`` placeholders refer to argument names (``{{`` and
``}}`` escape braces). Subjects are shown by name, reals with two decimals.

Generated sections
~~~~~~~~~~~~~~~~~~

Only ``sorts``, ``verdicts`` (the verdict predicates), the rules, ``verdict``, ``stopping`` and the ``Manual`` entries are
written by hand.
Every ``predicates``/``actions`` entry has a ``generator`` list naming who produces it:

========================  ==================================================================================
``Plugin:<Name>``         a type plugin (``Types/<Name>``) declares it in its ``RegisterPlugin`` export
``GenericPlugin:<Name>``  a generic plugin (``GenericPlugins/<Name>``)
``SmartViewer:<Name>``    a core viewer (``Buffer``, ``Text``, ``Dissasm``, ...)
``Core:HDF``              the engine (built-ins and ``Done_a``)
``Core:Content``          the engine's content actions (``CheckBase64``, ``DecodeBase64``, ``IsBase64``)
``Rule:<RuleName>``       a derived predicate: the head of that assertion rule (its arity is inferred from the body)
``Manual``                hand-written; never modified or removed by ``hdf augment``
========================  ==================================================================================

Recommended workflow: edit the rules, run ``GView hdf augment`` to regenerate the vocabulary, run ``GView hdf validate``
(also in CI). At run time, a plugin that declares a symbol missing from ``HDF.json`` gets it appended in memory with a
warning (no rule can use it); a symbol whose arity or sorts differ from ``HDF.json`` is rejected (its disclosures fail and
are logged).

Command line
------------

``GView hdf validate [file] [--json]``
   Checks the specification (sorts, arities, ill-sorted terms, unsafe rules, verdict arities, outcome set, verdict,
   unique rule names), the generator lists and the drift against the installed modules: a symbol declared by a module but
   missing from the file, a generator that no longer declares a symbol, arity/sort differences (errors), denotation or
   generator-list differences, unused predicates and actions that only ``Manual`` can produce (warnings). Exit code 0 when
   there is no error; ``--json`` prints the report as JSON. The application is not initialised: the plugins are only loaded
   to call ``RegisterPlugin``.

``GView hdf augment [file] [--output <file>] [--dry-run] [--check]``
   Collects the declarations of the core, of every ``Types/lib*.tpl`` and ``GenericPlugins/lib*.gpl`` and infers the derived
   predicates from the rule heads (quoted constants are ``String``, numbers with ``.`` or an exponent ``Real``, other
   numbers ``Int``). ``Manual`` entries (or entries without ``generator``) are kept verbatim; module/rule entries are rewritten
   from the declarations; entries nobody declares any more are removed; new entries are appended sorted by name. The file
   is replaced atomically and the result is validated. ``--dry-run`` prints the diff and writes nothing, ``--check`` exits 1
   when the file is not up to date (use it in CI).

.. code-block:: bash

   GView hdf augment HDF.json --dry-run
   GView hdf validate HDF.json

The HDF window
--------------

``Alt+F11`` opens the window of the disclosure session of the current file:

* **Subject**: the subject tree (children are the subjects extracted from it); under each subject its assertions (``den``,
  ``@ certainty`` when below 1, and the source or the plugin's explanation) and its selectable actions. ``Enter`` on an
  action executes it (the trace records the step); actions no tool can execute are greyed. When the action opens a new
  subject the window can close and focus it.
* **Actions**: one row per transition (initial extraction, observations, steps ``beta_i`` with their status), with the
  number of disclosed and derived assertions.
* **Summary**: ``Ctrl+R`` asks the configured smart assistant to summarise ``Gamma_i`` and recommend actions *by number*
  from ``Selectable(Gamma_i)``; ``Ctrl+E`` executes the first recommended action that is still selectable. The assistant
  never executes anything by itself and cannot add actions or rules. Disabled when the course policy disables LLM hints.
* **Report**: the explanation of the current verdict (outcome; ``label`` of the input and of the deciding subject;
  one line per clause of the label that holds, such as ``HasMaliciousness(payload.exe) @ 0.75 >= 0.70 [holds]``, or the
  reason of ``Inconclusive``; the verdict assertions with their rules, premises, the composition of their certainty
  (``certainty: 0.75 (x) 1.00 (x) 1.00 (x) 1.00 = min(0.75, 1.00, 1.00, 1.00) = 0.75``) and derivation trees, whose leaves
  are the directly disclosed assertions with the action that reported them and the assertions that enabled it; provenance
  path; trace with what every step returned; stop reason) and the derivation tree of the assertion selected in the
  Subject tab. The status line (``Verdict: ...``) shows the verdict the session computed after its last transition, e.g.
  ``Malicious (conclusive, via payload.exe)``, ``Benign (conclusive, settled: the exploration is exhausted)``,
  ``Unknown (provisional Benign: settles at exhaustion, 2 non-repeatable action(s) not executed)``,
  ``Unknown (no label satisfied)`` or ``Unknown (conflict: Malicious, Benign)``.

``Ctrl+F`` finishes the process (manual stop): the session is frozen and the report shows the stop reason. ``F5`` rebuilds
the views.

The running example
-------------------

``tools/hdf_running_example`` reproduces the running example of the HDF chapter (the table "The running example as an
abstract execution") in the real application. ``make_running_example.py <dir>`` writes a crafted ``networkTraffic.pcap``
with two HTTP downloads: a bitmap and ``invoice.docm``, a Word document with a VBA project whose custom XML part (stored
uncompressed) is the suspicious XML fragment; inside it, a base64 block decodes to a small PE (it only calls
``ExitProcess``) whose strings and imports look like a crypto stealer. ``run_running_example.py <GView.exe> [<dir>]``
drives ``GView.exe test`` (the headless test terminal) like the chapter's analyst: ``CheckConnections``, the two
``ExtractConnectionData``, ``CheckMacros``, ``CheckScripts``, the two selections (``ReanalyzeSelection``: Buffer viewer,
``F5`` GoTo, ``Shift+Right``, ``Enter``), ``CheckBase64``, ``DecodeBase64`` and ``CheckSuspicDetails``. It checks the
assertions of every row, the verdict assertion ``HasMaliciousness @ 0.75`` (rule ``CryptoStealer``), the clause and the
composition lines of the report and the conclusive stop after ten steps, and saves the Subject, Actions and Report screens.

.. code-block:: bash

   python tools/hdf_running_example/run_running_example.py bin/Release/GView.exe out/running_example

``gview.ini``
-------------

.. code-block:: ini

   [HDF]
   SpecificationFile = HDF.json   ; relative: current folder, then the folder of the executable
   StoppingPolicy = specification ; conclusive | manual | exhaustive (overrides HDF.json); specification: use HDF.json
   MaxSteps = 0                   ; > 0: stop after that many executed actions (overrides HDF.json)
   MaxDerivedPerStep = 1000000    ; safety cap of one closure (the closure is sound but incomplete when it is reached)

Plugin API
----------

A plugin declares its vocabulary in the (optional, mandatory for in-tree plugins) ``RegisterPlugin`` export, discloses
assertions about its window's subject from ``PopulateWindow`` (they form the initial extraction ``Init_T(x)``) and executes
the actions it owns through ``GView::HDF::ActionExecutorInterface``. A PCAP-sized example:

.. code-block:: cpp

   PLUGIN_EXPORT void RegisterPlugin(Reference<GView::PluginRegistry> registry)
   {
       auto& v = registry->HDFVocabulary();      // future metadata sections are added to PluginRegistry, never as new exports
       v.Predicate("IsPCAP", { { "x", "Subject" } }, "{x} is a network capture");
       v.Predicate("HasConnectionWithExecutable", { { "c", "Subject" }, { "name", "String" } }, "connection {c} transfers {name}");
       v.Action("CheckConnections", { { "x", "Subject" } }, "Identify the connections in {x}");
   }

   PLUGIN_EXPORT bool PopulateWindow(Reference<GView::View::WindowInterface> win)
   {
       auto file    = win->GetObject()->GetContentType<MyFile>();
       auto hdf     = win->GetHDF();
       auto subject = win->GetSubject();
       file->isPcap = hdf->Predicate("IsPCAP");
       hdf->Disclose(subject, file->isPcap, { subject });                       // part of Init_T(subject)
       // MyFile implements GView::HDF::ActionExecutorInterface; the executor is dropped when the window closes
       hdf->RegisterActionExecutor(hdf->Action("CheckConnections"), subject, file.ToBase<GView::HDF::ActionExecutorInterface>());
       return true;
   }

   GView::HDF::ActionStatus MyFile::Execute(const GView::HDF::GroundActionView& action, const GView::HDF::ActionInput*,
                                            GView::HDF::DisclosureSink& out)
   {
       for (auto& stream : streams) {
           auto c = out.CreateSubject(stream.name, out.Self());           // ExtractedFrom(c, x), HasName(c, name)
           out.Assert(hasConnectionWithExecutable, { c, stream.file });   // part of Gamma_beta, certainty 1
           out.Assert(looksLikeDropper, { c }, 0.6);                      // a heuristic: base certainty 0.6
       }
       return GView::HDF::ActionStatus::Success;                         // Done_CheckConnections(x) is added by the engine
   }

* ``Disclose`` / ``Assert`` return ``false`` (and log) on an unknown predicate, a wrong arity, a value that is not
  representable in the declared sort, a subject of another session, or a certainty outside ``[0, 1]``. They never throw.
  An assertion disclosed again keeps the largest certainty reported for it.
* The type of a subject is observed in ``Init_T(x)``: ``hdf->DiscloseUnary(subject, names, explanation)`` discloses
  ``p(subject)`` for every unary predicate named (a name ``HDF.json`` does not declare is logged and skipped). The shipped
  plugins disclose ``IsPE`` (PE), ``IsPCAP`` (PCAP), ``IsPicture`` and ``IsBMP`` (BMP), ``IsArchive`` (ZIP; also ``IsWord``
  for an Office Open XML document with a ``word/document.xml`` part), ``IsWord`` (DOC: a compound file with a VBA project
  and a ``WordDocument`` stream) and ``IsXML`` (XML).
* ``CheckConnections(x)`` (PCAP) creates one subject, with ``IsConnection(c)``, per connection whose data the plugin
  recognizes (today an HTTP message body with a ``Content-Length``) and per connection that transfers an executable or a
  script (also ``HasConnectionWithExecutable`` / ``HasConnectionWithScript``); at most 4 096, the executable and script
  connections first. Other traffic (TLS, DNS, chunked HTTP) gets no subject. A connection has no byte content of its
  own (no ``HasContent``). ``ExtractConnectionData(c)`` opens the transferred data (the first HTTP response body) as a
  child of ``c``.
* The other shipped actions and their tools:

  ========================  ===============================  ======================================================================
  Action                    Tool                             Discloses
  ========================  ===============================  ======================================================================
  ``CheckMacros(x)``        ZIP (.docx/.docm), DOC           ``HasMacros(x)`` when the document has a VBA project
                                                             (``word/vbaProject.bin`` or a part declared as a VBA project in
                                                             ``[Content_Types].xml``; the modules of the compound file)
  ``CheckScripts(x)``       ZIP (.docx/.docm)                ``HasScript(x)`` when the package stores a script file (``.js``,
                                                             ``.vbs``, ``.ps1``, ``.bat``, ``.hta``, ...) or an embedded OLE
                                                             object (``word/embeddings/*.bin``) packages one; no tool yet for a
                                                             Word 97-2003 document
  ``CheckBase64(x)``        the engine (any subject with     ``IsBase64(x)`` when the content is base64 text (read as a
                            an open window)                  stream; hex-only or letter-only text is not taken for base64)
  ``DecodeBase64(x)``       the engine                       a new subject ``x (base64 decoded)`` extracted from ``x``, opened in its
                                                             own window (its type plugin discloses into the same step); at most
                                                             64 MiB of base64 text; fails when no window opens
  ``CheckSuspicDetails(x)`` PE                               ``ContainsDomain(x, "http://host")`` (or ``https://``, the host as
                                                             written) for the URLs of its strings,
                                                             ``UsesCryptoWallets(x)`` (wallet files and folders named in its
                                                             strings), ``UsesNetworkAPIs(x)`` (imports from ws2_32, wsock32,
                                                             wininet, winhttp, urlmon); the first 64 MiB are scanned
  ========================  ===============================  ======================================================================

  An action that finds nothing still succeeds (``Done_a`` is added; no negative assertion).
* A window that an executor opens after ``CreateSubject`` (``GView::App::OpenBuffer`` ...) is attached to that subject and
  its ``PopulateWindow`` disclosures belong to the same step. ``CreateSubject(name, parent, false)`` creates a subject
  without byte content of its own (no ``HasContent``, so the content actions are not offered for it).
* Disclosures made outside ``PopulateWindow`` and outside a step (a plugin command) should be grouped with
  ``auto scope = hdf->BeginObservation(subject, "CommandName");``: everything disclosed until ``scope`` is destroyed is one
  observation transition (the closure runs once).
* Executors are owned by a subject: a ground action is executed by the executor registered for its first ``Subject``
  argument; a subject without content of its own (a connection) uses the executor of its closest ancestor. Executors are
  dropped when the window of their subject closes, and an executor answers only for the subject it was registered for.
