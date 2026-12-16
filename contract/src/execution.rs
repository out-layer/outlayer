use crate::*;
use near_sdk::serde_json::json;

#[near_bindgen]
impl Contract {
    /// Request off-chain execution
    ///
    /// # Arguments
    /// * `source` - Execution source: GitHub repo, WasmUrl, or Project reference
    /// * `resource_limits` - Optional resource limits for execution (default: 1B instructions, 128MB, 60s)
    ///                      If None, only compilation is performed (compile-only mode)
    /// * `input_data` - Optional input data for the WASM program (default: empty string)
    /// * `secrets_ref` - Optional reference to secrets (profile + account_id)
    /// * `response_format` - Optional output format: Bytes, Text, or Json (default: Text)
    /// * `payer_account_id` - Optional account to receive refunds (default: sender)
    /// * `params` - Optional request parameters (force_rebuild, store_on_fastfs)
    ///
    /// # Execution Source
    /// You can specify code in three ways:
    /// - `GitHub { repo, commit, build_target }` - Compile from GitHub repository
    /// - `WasmUrl { url, hash, build_target }` - Use pre-compiled WASM from URL
    /// - `Project { project_id, version_key }` - Use registered project (version_key=None for active version)
    ///
    /// # Compile-only Mode
    /// If `resource_limits` is None, only compilation is performed:
    /// - WASM is compiled and cached
    /// - No execution occurs
    /// - Useful for pre-compiling expensive builds
    ///
    /// # Secrets
    /// Secrets are stored in contract and accessed via references:
    /// 1. Store secrets once: `store_secrets(accessor, profile, encrypted_data, access_rules)`
    /// 2. Reference them in execution: `secrets_ref: { profile: "default", account_id: "alice.near" }`
    /// 3. Worker will fetch and decrypt secrets via keystore
    #[payable]
    pub fn request_execution(
        &mut self,
        source: ExecutionSource,
        resource_limits: Option<ResourceLimits>,
        input_data: Option<String>,
        secrets_ref: Option<SecretsReference>,
        response_format: Option<ResponseFormat>,
        payer_account_id: Option<AccountId>,
        params: Option<RequestParams>,
    ) {
        self.assert_not_paused();

        // A reference to a profile the contract could never have stored is
        // refused at the door, naming the rule — the one `store_secrets`
        // applies — so the worker never asks the keystore for it and nothing
        // sits in `pending_requests` for a run that cannot have a secret.
        if let Some(why) = secrets_ref.as_ref().and_then(|r| crate::secrets::profile_shape_error(&r.profile)) {
            env::panic_str(&format!(
                "secrets_ref.profile must be {} ({why}); the contract stores no such profile",
                crate::secrets::PROFILE_RULE
            ));
        }

        // Resolve ExecutionSource to CodeSource (and get project_uuid if applicable)
        let (resolved_source, project_uuid) = self.resolve_execution_source(&source);

        // A source given inline is held to the rule a project version is; a
        // project's version was held to it when it was added.
        if !matches!(source, ExecutionSource::Project { .. }) {
            crate::projects::assert_code_source(&resolved_source);
        }

        // Use provided limits or defaults (for execute mode). A field left out
        // takes its default: the worker parses every field as a number.
        let limits = resource_limits.clone().unwrap_or_default().with_defaults();

        // The storage namespace is the contract's to name: the uuid of the
        // Project source, and none for code given inline. A caller's own
        // `params.project_uuid` would otherwise run any code inside another
        // project's storage.
        let mut request_params = params.unwrap_or_default();
        request_params.project_uuid = project_uuid;

        // Determine if this is compile-only mode
        let compile_only = request_params.compile_only || resource_limits.is_none();

        // Validate: WasmUrl source cannot have force_rebuild
        if matches!(resolved_source, CodeSource::WasmUrl { .. }) && request_params.force_rebuild {
            env::panic_str("force_rebuild is not applicable for WasmUrl code source");
        }

        // Validate: store_on_fastfs requires force_rebuild (to ensure fresh compilation)
        if request_params.store_on_fastfs && !request_params.force_rebuild {
            env::panic_str("store_on_fastfs requires force_rebuild to ensure fresh compilation and upload");
        }

        // Validate: compile_only mode should not have input_data
        if compile_only && input_data.is_some() && !input_data.as_ref().unwrap().is_empty() {
            env::panic_str("input_data must be empty for compile_only mode - compilation does not use input_data");
        }

        // Validate resource limits against hard caps (only in execute mode)
        if !compile_only {
            let max_instructions = limits.max_instructions.unwrap_or_default();
            let max_execution_seconds = limits.max_execution_seconds.unwrap_or_default();

            assert!(
                max_instructions <= MAX_INSTRUCTIONS,
                "Requested max_instructions {} exceeds hard limit of {}",
                max_instructions,
                MAX_INSTRUCTIONS
            );

            assert!(
                max_execution_seconds <= MAX_EXECUTION_SECONDS,
                "Requested max_execution_seconds {} exceeds hard limit of {} seconds",
                max_execution_seconds,
                MAX_EXECUTION_SECONDS
            );

            let max_memory_mb = limits.max_memory_mb.unwrap_or_default();
            assert!(
                max_memory_mb <= MAX_MEMORY_MB,
                "Requested max_memory_mb {} exceeds hard limit of {} MB",
                max_memory_mb,
                MAX_MEMORY_MB
            );
        }

        // Calculate cost: base fee for compile-only, full estimate for execute
        let estimated_cost = if compile_only {
            self.base_fee // Only base fee for compile-only
        } else {
            self.estimate_cost(&limits)
        };

        // Parse attached_usd for project owner (developer payment in stablecoin)
        let attached_usd = request_params.attached_usd.map(|d| d.0).unwrap_or(0);

        // Extract project_id from ExecutionSource if it's a Project source
        let project_id = match &source {
            ExecutionSource::Project { project_id, .. } => Some(project_id.clone()),
            _ => None,
        };

        // A priced project is charged for the operation it was asked to
        // perform, exactly.
        //
        // The operation is read out of `input_data` — the SAME bytes the guest
        // will dispatch on, under the one universal field name. That is the
        // whole reason the format is fixed rather than per-connector: there is
        // one value, so there is nothing to bind to anything and nothing that
        // can diverge. The contract does not need to know what a connector is
        // or how it reads its requests.
        //
        // At LEAST the price, not exactly it. It WAS exact, to avoid the
        // question of who returns the difference; the answer turned out to be
        // the settlement itself, which already re-reads the price to find the
        // author's share and can hand the excess back with no second copy of
        // the price anywhere. See `payment::settle_attached`.
        //
        // Not applied to compile-only requests: they compile and stop, so there
        // is no operation to charge for and no output to obtain.
        //
        // The gate follows the PROJECT, not the bytes. The same code is
        // reachable unpriced as a `WasmUrl` or `GitHub` source — the version's
        // source is public — and that is fine: what makes a connector worth
        // paying for is its project-scoped secrets and its storage namespace,
        // and the keystore releases `Project` secrets only to a run of the
        // project itself, while `project_uuid` is set only for a Project
        // source. The bytes alone do nothing the caller could not build.
        //
        // EVERY version of a priced project is sellable, by `version_key`,
        // at the price of the operation named in `input_data`. Which builds
        // stay callable is the project owner's decision, made with
        // `remove_version`: a build that should no longer be sold is removed,
        // not kept behind a flag.
        if !compile_only {
            if let Some(pricing) = project_id.as_ref().and_then(|id| self.project_pricing.get(id)) {
                let id = project_id.as_deref().unwrap_or_default();

                let operation = crate::payment::operation_from_input(input_data.as_deref())
                    .unwrap_or_else(|e| {
                        env::panic_str(&format!("Project '{}' is priced per operation. {}", id, e.message()))
                    });

                // An operation with no row is refused, never run for free:
                // otherwise naming an operation we never priced is how a caller
                // runs our workers for nothing.
                let price = crate::payment::price_for_operation(&pricing, &operation)
                    .unwrap_or_else(|| {
                        env::panic_str(&format!(
                            "Project '{}' does not sell operation '{}'. See get_project_pricing.",
                            id, operation
                        ))
                    });

                // At LEAST the price. Attaching more is allowed and the excess
                // comes back — see the callback, which credits the difference
                // to the caller's balance and splits only the price.
                //
                // The alternative was to require the exact figure, which meant
                // every caller reading the price list before every call and
                // getting it wrong when a price moved between the two. Change
                // is cheaper: the contract already knows the price at
                // settlement, because it re-reads the same `operation` to find
                // the author's share, so nothing new has to be looked up and
                // no second copy of the price exists anywhere.
                assert!(
                    attached_usd >= price,
                    "Operation '{}' of '{}' costs {}; attach at least that as attached_usd (got {}). Anything over comes back.",
                    operation, id, price, attached_usd
                );
            }
        }

        // Validate: attached_usd only valid for Project source
        if attached_usd > 0 {
            assert!(
                matches!(source, ExecutionSource::Project { .. }),
                "attached_usd is only valid for Project execution source"
            );

            // Check user has enough stablecoin balance
            let caller = env::predecessor_account_id();
            let user_balance = self.user_stablecoin_balances.get(&caller).unwrap_or(0);
            assert!(
                user_balance >= attached_usd,
                "Insufficient stablecoin balance. Required: {}, available: {}",
                attached_usd,
                user_balance
            );

            // Deduct from user's stablecoin balance
            self.user_stablecoin_balances.insert(&caller, &(user_balance - attached_usd));
            log!(
                "Deducted {} stablecoin from {} for developer payment (remaining: {})",
                attached_usd,
                caller,
                user_balance - attached_usd
            );
        }

        // The NEAR attached covers the compute estimate and, for a large
        // `input_data`, the bytes it will hold in state while pending. The
        // storage part is inside `payment` and comes back with the rest at
        // settlement: on success the refund is everything above the cost, on
        // failure and timeout everything above the base fee, on a cancel
        // everything above the base fee or everything — none of those paths
        // keeps it, so none has to know about it.
        let payment = env::attached_deposit().as_yoctonear();
        let input_len = input_data.as_ref().map_or(0, |d| d.len());
        near_sdk::require!(
            input_len <= MAX_INPUT_DATA_BYTES,
            format!(
                "input_data is {} bytes; at most {} (what one transaction can carry)",
                input_len, MAX_INPUT_DATA_BYTES
            )
        );
        let input_storage = input_storage_deposit(input_len);
        let required_payment = estimated_cost + input_storage;

        assert!(
            payment >= required_payment,
            "Insufficient payment: required {} yoctoNEAR ({} for compute, {} held for {} bytes of input_data beyond the free {}), got {} yoctoNEAR",
            required_payment,
            estimated_cost,
            input_storage,
            input_len,
            INPUT_DATA_FREE_BYTES,
            payment
        );

        // Clean up stuck requests first: the space they free is what this request is stored in.
        if env::prepaid_gas().saturating_sub(env::used_gas())
            >= response_gas(input_len).saturating_add(SWEEP_GAS_RESERVE)
        {
            self.sweep_stale();
        }

        let request_id = self.next_request_id;
        self.next_request_id += 1;

        // predecessor_id = contract that called OutLayer (e.g. token.near)
        // signer_id = real user who signed the transaction (e.g. alice.near)
        //
        // The identity a secret's access condition is judged against is the
        // SIGNER, deliberately: this is what makes OutLayer composable from
        // other contracts. A DeFi contract the user transacts with can request
        // an execution on the user's behalf, the user's own secrets admit it,
        // and the result comes back to that contract as the return value of
        // this call. The predecessor is carried alongside, so a secret's owner
        // who wants to limit which contracts may stand in between writes a
        // `Predecessor{…}` leaf (see `types::AccessCondition::Predecessor`);
        // without one, any contract the owner calls may relay.
        let predecessor_id = env::predecessor_account_id();
        let signer_id = env::signer_account_id();

        // Payer: explicitly provided account or fallback to predecessor
        let payer_account_id = payer_account_id.unwrap_or_else(|| predecessor_id.clone());
        let format = response_format.unwrap_or_default();

        // Check if input_data is too large for event log (NEAR has 16KB limit per log)
        // Large payloads are stored in state only, worker fetches via get_request()
        let input_data_in_state = input_data
            .as_ref()
            .map(|d| d.len() >= INPUT_DATA_EVENT_THRESHOLD)
            .unwrap_or(false);

        // For large payloads, don't include in event - worker will fetch from state
        let input_data_for_event = if input_data_in_state {
            String::new()
        } else {
            input_data.as_ref().cloned().unwrap_or_default()
        };

        // Create execution request data for yield (send resolved_source to worker)
        let request_data = json!({
            "request_id": request_id,
            "sender_id": signer_id,
            "predecessor_id": predecessor_id,
            "code_source": resolved_source,
            "resource_limits": limits,
            "input_data": input_data_for_event,
            "input_data_in_state": input_data_in_state,
            "secrets_ref": secrets_ref.as_ref(),
            "response_format": format,
            "payment": U128::from(payment),
            "attached_usd": U128::from(attached_usd),
            "timestamp": env::block_timestamp(),
            "compile_only": compile_only,
            "force_rebuild": request_params.force_rebuild,
            "store_on_fastfs": request_params.store_on_fastfs,
            "use_bound_identity": request_params.use_bound_identity,
            "project_uuid": request_params.project_uuid,
            "project_id": project_id
        });

        // Create yield promise to pause execution. The callback's gas grows
        // with the input it will have to remove from state (`response_gas`),
        // and is reserved here out of the caller's prepaid gas; the weight
        // adds whatever this call leaves unused.
        let promise_idx = env::promise_yield_create(
            "on_execution_response",
            &request_data.to_string().into_bytes(),
            response_gas(input_len),
            GasWeight::default(),
            DATA_ID_REGISTER,
        );

        // Get data_id for the yield promise
        let data_id: CryptoHash = env::read_register(DATA_ID_REGISTER)
            .expect("Register is empty")
            .try_into()
            .expect("Wrong register length");

        // Store the pending execution request
        // Note: sender_id in ExecutionRequest stores predecessor (contract that called us)
        // This is used for authorization checks (cancel_stale_execution)
        let execution_request = ExecutionRequest {
            request_id,
            data_id,
            sender_id: predecessor_id.clone(),
            execution_source: source.clone(),
            resolved_source: resolved_source.clone(),
            resource_limits: limits.clone(),
            payment,
            timestamp: env::block_timestamp(),
            secrets_ref,
            response_format: format.clone(),
            input_data,
            payer_account_id,
            attached_usd,
            pending_output: None,
            output_submitted: false,
        };

        self.pending_requests
            .insert(&request_id, &execution_request);
        request_meta().insert(
            &request_id,
            &RequestMeta { admitted_height: env::block_height(), held_bytes: input_len as u64 },
        );
        request_signer().insert(&request_id, &signer_id);

        // Emit event for workers to catch
        events::emit::execution_requested(&self.event_standard, &self.event_version, &request_data.to_string(), data_id);

        // Return the promise to pause execution
        env::promise_return(promise_idx)
    }



    /// Worker calls this to submit large execution output (> 1024 bytes)
    /// This is the first step of 2-call flow for large outputs
    pub fn submit_execution_output(&mut self, request_id: u64, output: ExecutionOutput) {
        // Only operator can submit execution data
        self.assert_operator();

        // No resources are reported on this path: the compute estimate stands for the cost.
        let stored = StoredOutput::from(output);
        let request = self.pending_requests.get(&request_id).expect("Execution request not found");
        let cost = self.estimate_cost(&request.resource_limits);
        if let Some(reason) = self.output_refusal(request_id, stored.len(), cost) {
            env::panic_str(&reason);
        }
        self.submit_execution_output_internal(request_id, stored);
    }

    /// Worker calls this to submit large output AND resolve in one transaction (recommended)
    ///
    /// This method combines submit_execution_output + resolve_execution into a single call:
    /// 1. Stores the large output in contract storage
    /// 2. Immediately calls resolve_execution_internal with metadata only
    ///
    /// This saves ~1-2 seconds compared to two separate transactions.
    ///
    /// # Arguments
    /// * `request_id` - Request ID
    /// * `output` - Large execution output (> 1024 bytes)
    /// * `success` - Whether execution succeeded
    /// * `error` - Error message if failed
    /// * `resources_used` - Actual resource consumption
    pub fn submit_execution_output_and_resolve(
        &mut self,
        request_id: u64,
        output: ExecutionOutput,
        success: bool,
        error: Option<String>,
        resources_used: ResourceMetrics,
        compilation_note: Option<String>,
    ) {
        // Only operator can submit execution data
        self.assert_operator();

        // An output the payment cannot hold is not stored. A run that succeeded still stands
        // and settles as one: its cost and a priced operation's price are charged, the callback
        // returns `null`, and the reason is in its event. A failed run settles as failed.
        let stored = StoredOutput::from(output);
        let cost = self.calculate_cost(&resources_used);
        // A refusal drops the compilation note and the worker's error: the reason must fit the
        // yield-resume payload.
        let (success, error, compilation_note, output_refused) =
            match self.output_refusal(request_id, stored.len(), cost) {
                Some(reason) if success => (true, None, None, Some(reason)),
                Some(reason) => (false, Some(reason), None, None),
                None => {
                    // Step 1: Store the large output
                    self.submit_execution_output_internal(request_id, stored);
                    (success, error, compilation_note, None)
                }
            };

        // Step 2: Immediately resolve with metadata only (no Promise needed!)
        let response = ExecutionResponse {
            success,
            output: None, // Output already stored above, or refused
            error,
            resources_used,
            compilation_note,
            refund_usd: None, // Large output flow doesn't support refund
            output_refused,
        };

        log!(
            "Resolving execution for request_id: {} (combined flow)",
            request_id
        );

        // Call resolve directly in the same function call
        self.resolve_execution_internal(request_id, response);
    }



    /// Worker calls this to resolve execution (small output) or finalize after submit_execution_output (large output)
    ///
    /// For outputs <= 1024 bytes: Call this directly with output in response
    /// For outputs > 1024 bytes: Call submit_execution_output first, then call this
    /// Or use submit_execution_output_and_resolve for optimized 1-call flow
    pub fn resolve_execution(&mut self, request_id: u64, response: ExecutionResponse) {
        // Only operator can resolve executions
        self.assert_operator();

        let response = ExecutionResponse { output_refused: None, ..response };
        self.resolve_execution_internal(request_id, response);
    }

    /// Callback function to handle execution completion.
    ///
    /// Its return value is what the calling contract receives: the output as
    /// a JSON value — the guest's JSON for `Json`, a string for `Text`, base64
    /// for `Bytes` — or `null` when the run failed or produced nothing.
    /// Written with `env::value_return` rather than returned as a
    /// `serde_json::Value`: the output is already serialised bytes (the
    /// worker's JSON, stored as such), and building a value tree from it only
    /// to serialise it again made the callback's gas grow with the output —
    /// the output being the guest's, that was a cost a caller could set and a
    /// callback a caller could make fail. `output_return_bytes` is the whole
    /// conversion and is pinned by tests against the value-tree form.
    #[allow(unused_variables)]
    #[private]
    pub fn on_execution_response(
        &mut self,
        request_id: u64,
        sender_id: AccountId,
        code_source: CodeSource,
        resource_limits: ResourceLimits,
        payment: U128,
        #[callback_result] response: Result<ExecutionResponse, PromiseError>,
    ) {
        // Remove the pending request and check if output was submitted separately
        if let Some(request) = self.take_pending_request(request_id) {
            self.total_executions += 1;

            match response {
                Ok(mut exec_response) => {
                    // The output, as stored bytes: from state when it came by
                    // the 2-call flow, from the response otherwise. Never
                    // parsed here.
                    let stored_output: Option<StoredOutput> =
                        if request.output_submitted && exec_response.success {
                            log!("Retrieving large output from storage for request_id: {}", request_id);
                            request.pending_output.clone()
                        } else {
                            exec_response.output.take().map(StoredOutput::from)
                        };

                    if exec_response.success {
                        // What the run cost, capped at what was attached FOR
                        // COMPUTE: the storage part of `payment` is held, not
                        // offered, and comes back whatever the run burned.
                        // The cap also keeps `total_fees_collected` honest when
                        // compile time — which `estimate_cost` does not
                        // include — takes the cost past the compute deposit.
                        let storage_part = held_storage(&request);
                        let chargeable = payment.0.saturating_sub(storage_part);
                        let cost = self.calculate_cost(&exec_response.resources_used).min(chargeable);

                        // Handle stablecoin payment with refund support
                        if request.attached_usd > 0 {
                            // What the operation cost, and what was merely
                            // attached. For a priced project those differ
                            // whenever the caller rounded up — admission takes
                            // at least the price and the excess is theirs.
                            //
                            // Read from the same table and the same
                            // `input_data` the price came from, so there is one
                            // copy of the price and it is the chain's.
                            let priced: Option<(AccountId, u128, u16)> =
                                if let ExecutionSource::Project { project_id, .. } =
                                    &request.execution_source
                                {
                                    self.project_pricing.get(project_id).and_then(|pricing| {
                                        let operation = crate::payment::operation_from_input(
                                            request.input_data.as_deref(),
                                        )
                                        .ok()?;
                                        let op = pricing
                                            .operations
                                            .iter()
                                            .find(|o| o.operation == operation)?;
                                        Some((
                                            pricing.author_account_id.clone(),
                                            op.price_usd.0,
                                            op.developer_share_bp,
                                        ))
                                    })
                                } else {
                                    None
                                };

                            // An unpriced project keeps the old meaning: what
                            // was attached is what was meant for the developer.
                            let price = priced
                                .as_ref()
                                .map(|(_, p, _)| *p)
                                .unwrap_or(request.attached_usd);

                            // The guest may still hand part of the PRICE back —
                            // its own decision about the work it did — and it
                            // cannot reach past the price into the change,
                            // which is not its money to give.
                            let (refund_usd, developer_amount) = crate::payment::settle_attached(
                                request.attached_usd,
                                price,
                                exec_response.refund_usd.map(|r| r as u128).unwrap_or(0),
                            );

                            // Both refunds belong to the caller: the change is
                            // theirs because they attached it, and the guest's
                            // own refund was taken out of the price on their
                            // behalf.
                            self.return_attached_usd(
                                &request.sender_id,
                                refund_usd,
                                "change and guest refund",
                            );

                            // Credit developer earnings if developer_amount > 0
                            if developer_amount > 0 {
                                // Who is left to pay. Resolved first, and as an
                                // option, because a project can be deleted
                                // between admission and settlement — and money
                                // with no payee has to go somewhere it can be
                                // accounted for.
                                let payee = match &request.execution_source {
                                    ExecutionSource::Project { project_id, .. } => self
                                        .projects
                                        .get(project_id)
                                        .map(|project| (project_id.clone(), project)),
                                    _ => None,
                                };

                                match payee {
                                    Some((project_id, project)) => {
                                        // For a PRICED project the money is split: the
                                        // connector's author takes the share their
                                        // operation carries, and what is left belongs to
                                        // the project's owner — us, since every connector
                                        // lives under our namespace.
                                        //
                                        // Everything needed is already on the request:
                                        // `input_data` was stored with it, so the operation
                                        // is re-read from the same bytes admission priced,
                                        // and the share comes from the same table.
                                        //
                                        // The table is read again HERE rather than snapshot
                                        // at admission. The window is one execution and the
                                        // table is owner-only, so a change mid-flight is
                                        // both rare and ours; the alternative is a side map
                                        // holding a copy of the share for every pending
                                        // request, forever, to close a gap nobody but us
                                        // can open.
                                        //
                                        // The amount being split is NOT fixed at admission
                                        // any more, and saying so was wrong once the gate
                                        // became `>=`: the split base is the price as read
                                        // HERE, so raising a price — or unpricing the
                                        // project, which makes the whole attachment the
                                        // price — mid-flight turns a caller's change into
                                        // developer earnings. Bounded by what was attached,
                                        // owner-only, and accepted as such.
                                        let split = priced.as_ref().map(|(author, _, share)| {
                                            (
                                                author.clone(),
                                                crate::payment::split_payment(
                                                    developer_amount,
                                                    *share,
                                                ),
                                            )
                                        });

                                        match split {
                                            Some((author, split)) if split.author_usd > 0 => {
                                                let current = self.developer_earnings.get(&author).unwrap_or(0);
                                                self.developer_earnings.insert(&author, &(current + split.author_usd));
                                                let current = self.developer_earnings.get(&project.owner).unwrap_or(0);
                                                self.developer_earnings.insert(&project.owner, &(current + split.owner_usd));
                                                log!(
                                                    "Split {} stablecoin for project {}: {} to author {}, {} to owner {} (attached={}, refund={})",
                                                    developer_amount, project_id,
                                                    split.author_usd, author,
                                                    split.owner_usd, project.owner,
                                                    request.attached_usd, refund_usd
                                                );
                                            }
                                            // No price, no operation, or a zero share:
                                            // everything to the project's owner, exactly as
                                            // before. This is the path every ordinary
                                            // project takes and must keep taking.
                                            _ => {
                                                let current = self.developer_earnings.get(&project.owner).unwrap_or(0);
                                                self.developer_earnings.insert(&project.owner, &(current + developer_amount));
                                                log!(
                                                    "Credited {} stablecoin to developer {} for project {} (attached={}, refund={})",
                                                    developer_amount, project.owner, project_id, request.attached_usd, refund_usd
                                                );
                                            }
                                        }
                                    }
                                    // The project was deleted while this
                                    // execution was in flight, so there is
                                    // nobody left to credit. The caller gets
                                    // their money back: keeping it would leave
                                    // tokens on the contract that no balance
                                    // and no earnings row accounts for.
                                    None => self.return_attached_usd(
                                        &request.sender_id,
                                        developer_amount,
                                        "the project no longer exists",
                                    ),
                                }
                            }
                        }

                        // Refund excess NEAR payment (minus compute cost only, stablecoin is separate)
                        let refund = payment.0.saturating_sub(cost);
                        if refund > 0 {
                            // Transfer refund to payer account
                            near_sdk::Promise::new(request.payer_account_id.clone())
                                .transfer(NearToken::from_yoctonear(refund));
                        }

                        // Collect fee
                        self.total_fees_collected += cost;

                        // Log payment charged in easy-to-parse format for worker
                        log!("[[yNEAR charged: \"{}\"]]", cost);

                        // Emit success event
                        events::emit::execution_completed(
                            &self.event_standard,
                            &self.event_version,
                            &sender_id,
                            &code_source,
                            &exec_response.resources_used,
                            true,
                            exec_response.output_refused.as_deref(),
                            U128(cost),    // payment_charged
                            U128(refund),  // payment_refunded
                            exec_response.compilation_note.as_deref(),
                        );

                        // Log the result by kind and size only: a preview
                        // would mean walking the output, and this callback's
                        // cost must not grow with it.
                        let compilation_info = exec_response.compilation_note
                            .as_ref()
                            .map(|note| format!(", {}", note))
                            .unwrap_or_default();
                        let output_info = match &stored_output {
                            Some(StoredOutput::Bytes(b)) => format!("Bytes({} bytes)", b.len()),
                            Some(StoredOutput::Text(b)) => format!("Text({} bytes)", b.len()),
                            Some(StoredOutput::Json(b)) => format!("Json({} bytes)", b.len()),
                            None => "none".to_string(),
                        };
                        log!(
                            "Execution completed successfully. Output: {}, Resources: {{ instructions: {}, time_ms: {} }}, Cost: {} yoctoNEAR, Refund: {} yoctoNEAR{}",
                            output_info,
                            exec_response.resources_used.instructions,
                            exec_response.resources_used.time_ms,
                            cost,
                            refund,
                            compilation_info
                        );

                        env::value_return(&output_return_bytes(stored_output.as_ref()));
                    } else {
                        // Execution failed: the developers earn nothing, the
                        // stablecoin goes back whole, and the NEAR charge is
                        // what the worker reports the run used — the same
                        // formula as a success, capped at the compute deposit,
                        // so the storage part of a large input always comes
                        // back. A failure before the guest ran reports little
                        // or nothing and costs about the base fee.
                        let storage_part = held_storage(&request);
                        let chargeable = payment.0.saturating_sub(storage_part);
                        let cost = self.calculate_cost(&exec_response.resources_used).min(chargeable);

                        let refund = payment.0.saturating_sub(cost);
                        if refund > 0 {
                            near_sdk::Promise::new(request.payer_account_id.clone())
                                .transfer(NearToken::from_yoctonear(refund));
                        }

                        self.return_attached_usd(
                            &request.sender_id,
                            request.attached_usd,
                            "execution failed",
                        );

                        self.total_fees_collected += cost;

                        // Log payment charged in easy-to-parse format for worker
                        log!("[[yNEAR charged: \"{}\"]]", cost);

                        // Get error message for event
                        let error_msg = exec_response.error.unwrap_or("Unknown error".to_string());

                        // Emit failure event with error details
                        events::emit::execution_completed(
                            &self.event_standard,
                            &self.event_version,
                            &sender_id,
                            &code_source,
                            &exec_response.resources_used,
                            false,
                            Some(&error_msg),
                            U128(cost),    // payment_charged
                            U128(refund),  // payment_refunded
                            exec_response.compilation_note.as_deref(),
                        );

                        // Log the failure (don't panic - state changes must persist!)
                        log!(
                            "Execution failed: {:?}. Resources: {{ instructions: {}, time_ms: {} }}. Refunded {} yoctoNEAR",
                            error_msg,
                            exec_response.resources_used.instructions,
                            exec_response.resources_used.time_ms,
                            refund
                        );

                        // `null` tells the calling contract the run failed.
                        env::value_return(&output_return_bytes(None));
                    }
                }
                Err(promise_error) => {
                    // Promise failed - refund NEAR (except base fee) and stablecoin
                    // Developer gets nothing on failure

                    // Refund NEAR minus the base fee, taken from the compute part only: the
                    // storage part of a large input or output comes back whatever the price is.
                    let storage_part = held_storage(&request);
                    let kept = payment.0.saturating_sub(storage_part).min(self.base_fee);
                    let refund = payment.0 - kept;
                    if refund > 0 {
                        near_sdk::Promise::new(request.payer_account_id.clone())
                            .transfer(NearToken::from_yoctonear(refund));
                    }

                    self.return_attached_usd(
                        &request.sender_id,
                        request.attached_usd,
                        "the execution promise failed",
                    );

                    self.total_fees_collected += kept;

                    // Log payment charged in easy-to-parse format for worker (only base fee charged on promise failure)
                    log!("[[yNEAR charged: \"{}\"]]", kept);

                    // Log the promise failure (don't panic - state changes must persist!)
                    log!(
                        "Execution promise failed: {:?}. Refunded {} yoctoNEAR",
                        promise_error, refund
                    );

                    env::value_return(&output_return_bytes(None));
                }
            }
        } else {
            log!(
                "Warning: Execution request {} not found in pending requests",
                request_id
            );

            env::value_return(&output_return_bytes(None));
        }
    }

    /// Cancel a request that is still pending after `EXECUTION_TIMEOUT`. Anyone may call it:
    /// the outcome does not depend on the caller. The payer gets back the NEAR above what the
    /// request is charged — the storage part of a large input always included — and the
    /// sender the whole of the stablecoin. A request still pending after the timeout is one
    /// whose callback never settled it (its yield is long spent), and its input and output
    /// hold the contract's storage until it is removed; letting anyone remove it means no one
    /// has to wait for the sender, or the owner, to free it. What is charged depends on
    /// whether the work was done:
    ///
    /// * output not delivered: the base fee, as a timed-out request pays —
    ///   admitted and announced, and a cancel that cost nothing would make a
    ///   request that outlived its callback cheaper than one that failed;
    /// * output delivered through the 2-call flow (`output_submitted`) but the
    ///   callback never settled it: the compute estimate for the limits — the
    ///   budget the caller reserved — since the run happened and its output
    ///   sits in state where a view can read it. Charging the estimate rather
    ///   than refusing keeps the sender's own way out open (the deposit for a
    ///   large input can be tens of NEAR), and leaves nothing to gain from
    ///   starving the callback on purpose.
    ///
    /// The owner's `emergency_cancel_execution` remains, and refunds in full.
    pub fn cancel_stale_execution(&mut self, request_id: u64) {
        let request = self
            .pending_requests
            .get(&request_id)
            .expect("Execution request not found");

        assert!(
            is_stale(request_id, request.timestamp),
            "Execution is not yet stale, please wait"
        );

        self.settle_stale(request_id);
    }

    /// `cancel_stale_execution` for many requests in one call, by anyone. A
    /// request that is gone or not yet stale is skipped, not refused, so one
    /// settled in the meantime does not fail the rest. Returns how many were
    /// cancelled. A batch shares one transaction's fixed cost: the cleanup of
    /// small stuck requests costs less gas than what each one is charged.
    pub fn cancel_stale_executions(&mut self, request_ids: Vec<u64>) -> u32 {
        near_sdk::require!(
            request_ids.len() <= MAX_STALE_CANCEL_BATCH,
            format!("At most {} requests per call", MAX_STALE_CANCEL_BATCH)
        );
        let mut cancelled = 0;
        for request_id in request_ids {
            let stale = self
                .pending_requests
                .get(&request_id)
                .map_or(false, |r| is_stale(request_id, r.timestamp));
            if stale && self.settle_stale(request_id) {
                cancelled += 1;
            }
        }
        log!("Cancelled {} stale executions", cancelled);
        cancelled
    }

    /// The oldest pending ids, from the sweep cursor up, judged by their
    /// `RequestMeta` alone: a gone id is passed, a stale one holding at most
    /// `SWEEP_MAX_HELD_BYTES` is settled, a larger stale one is passed (left
    /// to `cancel_stale_executions`), and a live one stops the sweep — every
    /// later id is newer. Ids grow with blocks, so the oldest pending request
    /// is always the first to go stale.
    pub(crate) fn sweep_stale(&mut self) {
        let start = env::storage_read(SWEEP_CURSOR_KEY)
            .and_then(|b| b.try_into().ok().map(u64::from_le_bytes))
            .unwrap_or(0);
        let mut metas = request_meta();
        let mut signers = request_signer();
        let (mut cursor, mut looks, mut settled) = (start, 0, 0);
        while cursor < self.next_request_id && looks < SWEEP_MAX_LOOKS && settled < SWEEP_MAX_SETTLED {
            looks += 1;
            if !self.pending_requests.contains_key(&cursor) {
                // Settled already: whatever is still kept beside it goes with
                // the cursor.
                metas.remove(&cursor);
                signers.remove(&cursor);
                cursor += 1;
                continue;
            }
            // The request itself is not read unless it is settled here.
            let Some(meta) = metas.get(&cursor) else {
                // Admitted before metas existed: left to the cancels.
                cursor += 1;
                continue;
            };
            if env::block_height() <= meta.admitted_height + STALE_AFTER_BLOCKS {
                break;
            }
            if meta.held_bytes as usize <= SWEEP_MAX_HELD_BYTES && self.settle_stale(cursor) {
                metas.remove(&cursor);
                signers.remove(&cursor);
                settled += 1;
            }
            cursor += 1;
        }
        if cursor != start {
            env::storage_write(SWEEP_CURSOR_KEY, &cursor.to_le_bytes());
        }
    }

    /// Settle a stale request: the one rule for `cancel_stale_execution` and
    /// `cancel_stale_executions`. Returns whether it was there to settle.
    fn settle_stale(&mut self, request_id: u64) -> bool {
        // Remove the request and return BOTH sides of what it took: the NEAR
        // above the charge, and the stablecoin admission debited for the
        // developers. A cancelled request earns the developers nothing, so
        // leaving the stablecoin behind would take a caller's money for work
        // they were never paid for.
        //
        // Removal is what makes this safe to pay out. It is the same single
        // token `on_execution_response` claims, so a request is settled here or
        // there, never in both.
        if let Some(stale_request) = self.take_pending_request(request_id) {
            let charge = if stale_request.output_submitted {
                self.estimate_cost(&stale_request.resource_limits)
            } else {
                self.base_fee
            };
            let storage_part = held_storage(&stale_request);
            let kept = stale_request.payment.saturating_sub(storage_part).min(charge);
            let refund = stale_request.payment - kept;
            if refund > 0 {
                near_sdk::Promise::new(stale_request.payer_account_id.clone())
                    .transfer(NearToken::from_yoctonear(refund));
            }
            self.total_fees_collected += kept;

            self.return_attached_usd(
                &stale_request.sender_id,
                stale_request.attached_usd,
                "the execution was cancelled as stale",
            );

            log!("[[yNEAR charged: \"{}\"]]", kept);
            log!(
                "Cancelled stale execution {}: refunded {} yoctoNEAR to payer {}, kept {} ({})",
                request_id,
                refund,
                stale_request.payer_account_id,
                kept,
                if stale_request.output_submitted { "the compute estimate: the output was delivered" } else { "the base fee" }
            );
            true
        } else {
            false
        }
    }
}

/// The bytes `on_execution_response` returns to the calling contract for an
/// output, or for none.
///
/// Byte for byte what serialising the equivalent `serde_json::Value` produced:
/// `Json` is the guest's JSON as the worker serialised it, returned as is;
/// `Text` is that text as one JSON string; `Bytes` is their base64 as one JSON
/// string; no output, a failed run and a run with no request are `null`. Text
/// that is not UTF-8 is reported as such rather than refused, as the view
/// `get_pending_output` reports it. Empty `Json` bytes — a value that could not
/// be serialised when stored — are `null`, never an empty answer a caller
/// cannot parse.
pub(crate) fn output_return_bytes(output: Option<&StoredOutput>) -> Vec<u8> {
    const NULL: &[u8] = b"null";
    match output {
        None => NULL.to_vec(),
        Some(StoredOutput::Json(bytes)) => {
            if bytes.is_empty() {
                NULL.to_vec()
            } else {
                bytes.clone()
            }
        }
        Some(StoredOutput::Text(bytes)) => {
            let text = match std::str::from_utf8(bytes) {
                Ok(text) => text,
                Err(_) => "[invalid UTF-8]",
            };
            serde_json::to_vec(text).unwrap_or_else(|_| NULL.to_vec())
        }
        Some(StoredOutput::Bytes(bytes)) => {
            use near_sdk::base64::{engine::general_purpose::STANDARD, Engine};
            serde_json::to_vec(&STANDARD.encode(bytes)).unwrap_or_else(|_| NULL.to_vec())
        }
    }
}

// ============================================================================
// Execution Source Resolution
// ============================================================================

impl Contract {
    /// Give an execution's stablecoin back to the account that attached it.
    ///
    /// One function, because the money can fail to be earned in SEVEN different
    /// ways — the guest hands part of it back, the guest fails, the promise
    /// dies, the project is gone by settlement, the caller cancels a stuck
    /// request, we cancel one for them, we clear a batch — and every one of them
    /// has to end in the same place.
    ///
    /// That count said five when this was written, and it was wrong: the two
    /// BULK admin paths were missed, and each destroyed a caller's stablecoin
    /// while dutifully returning their NEAR. An enumeration in a comment is not
    /// a guard. What to check when adding a caller is `take_pending_request`
    /// — the operation that ends a request is the one that owes the money back. A path that forgets is
    /// invisible from the outside: the tokens stay on the contract with no
    /// ledger row pointing at them, so no balance anyone can read ever says
    /// they are missing.
    ///
    /// Always `sender_id`, never `payer_account_id`. Admission debits the
    /// predecessor and stores exactly that account as `sender_id`, so it is the
    /// one the money came out of; `payer_account_id` is the NEAR side and may
    /// be somebody else entirely.
    pub(crate) fn return_attached_usd(&mut self, account: &AccountId, amount: u128, reason: &str) {
        if amount == 0 {
            return;
        }
        let current = self.user_stablecoin_balances.get(account).unwrap_or(0);
        self.user_stablecoin_balances.insert(account, &(current + amount));
        log!(
            "Returned {} stablecoin to {} ({})",
            amount,
            account,
            reason
        );
    }

    /// Resolve ExecutionSource to CodeSource for worker
    /// Returns (resolved_source, project_uuid)
    /// Secrets are passed as-is through secrets_ref parameter, no auto-lookup
    fn resolve_execution_source(
        &self,
        source: &ExecutionSource,
    ) -> (CodeSource, Option<String>) {
        match source {
            ExecutionSource::GitHub { repo, commit, build_target } => {
                (
                    CodeSource::GitHub {
                        repo: repo.clone(),
                        commit: commit.clone(),
                        build_target: build_target.clone(),
                    },
                    None,
                )
            }
            ExecutionSource::WasmUrl { url, hash, build_target } => {
                (
                    CodeSource::WasmUrl {
                        url: url.clone(),
                        hash: hash.clone(),
                        build_target: build_target.clone(),
                    },
                    None,
                )
            }
            ExecutionSource::Project { project_id, version_key } => {
                // Get project
                let project = self.projects.get(project_id)
                    .expect("Project not found");

                // Determine which version to use
                let version_to_use = version_key.clone().unwrap_or_else(|| {
                    assert!(
                        !project.active_version.is_empty(),
                        "Project has no active version"
                    );
                    project.active_version.clone()
                });

                // Get version info to get CodeSource
                let versions = self.project_versions.get(&project.uuid)
                    .expect("Project versions not found");

                let version_info = versions.get(&version_to_use)
                    .expect("Version not found");

                log!(
                    "Resolved project: {}, version: {:?}, source: {:?}, uuid: {}",
                    project_id, version_to_use, version_info.source, project.uuid
                );

                (version_info.source.clone(), Some(project.uuid.clone()))
            }
        }
    }

    /// Internal helper to submit execution output (used by both public methods)
    /// Why `len` bytes of output cannot be stored, if they cannot: more than
    /// `MAX_STORED_OUTPUT_BYTES`, or more than the payment holds — what is left
    /// of it above the run's cost and the stored input must cover
    /// `output_storage_deposit(len)`. The message names what to change.
    pub(crate) fn output_refusal(&self, request_id: u64, len: usize, cost: Balance) -> Option<String> {
        if len > MAX_STORED_OUTPUT_BYTES {
            return Some(format!(
                "{}: the output is {} bytes; at most {} can be stored",
                OUTPUT_TOO_LARGE, len, MAX_STORED_OUTPUT_BYTES
            ));
        }
        let request = self.pending_requests.get(&request_id).expect("Execution request not found");
        let needed = output_storage_deposit(len);
        let input = input_storage_deposit(request.input_data.as_ref().map_or(0, |d| d.len()));
        let left = request.payment.saturating_sub(input).saturating_sub(cost);
        if left >= needed {
            return None;
        }
        // Short: it travels in the yield-resume payload (1024 bytes) with the rest of the response.
        Some(format!(
            "{}: the output is {} bytes and needs {} yoctoNEAR held for its storage; the payment had {} \
             left after the run's cost. Attach more NEAR to request_execution: the rest is refunded",
            OUTPUT_STORAGE_UNPAID, len, needed, left
        ))
    }

    pub(crate) fn submit_execution_output_internal(&mut self, request_id: u64, stored_output: StoredOutput) {
        // Get the pending request
        let mut request = self
            .pending_requests
            .get(&request_id)
            .expect("Execution request not found");

        // Ensure output was not already submitted
        assert!(
            !request.output_submitted,
            "Output already submitted for this request"
        );

        let output_len = stored_output.len() as u64;
        request.pending_output = Some(stored_output);
        request.output_submitted = true;
        let mut metas = request_meta();
        if let Some(mut meta) = metas.get(&request_id) {
            meta.held_bytes += output_len;
            metas.insert(&request_id, &meta);
        }

        // Save updated request
        self.pending_requests.insert(&request_id, &request);

        log!(
            "Stored pending output for request_id: {}, data_id: {:?}",
            request_id,
            request.data_id
        );
    }

    /// Internal helper to resolve execution (no operator check)
    fn resolve_execution_internal(&mut self, request_id: u64, response: ExecutionResponse) {
        // Get the pending request
        let request = self
            .pending_requests
            .get(&request_id)
            .expect("Execution request not found");

        let data_id = request.data_id;

        // Calculate estimated cost for logging
        let estimated_cost = self.calculate_cost(&response.resources_used);

        log!(
            "Resolving execution for request_id: {}, data_id: {:?}, success: {}, output_submitted: {}, resources_used: {{ instructions: {}, time_ms: {}, compile_time_ms: {:?} }}",
            request_id,
            data_id,
            response.success,
            request.output_submitted,
            response.resources_used.instructions,
            response.resources_used.time_ms,
            response.resources_used.compile_time_ms
        );

        // Log cost in easy-to-parse format for worker
        log!("[[yNEAR charged: \"{}\"]]", estimated_cost);

        // For large outputs, we only pass metadata through resume (output stays in storage)
        // The callback will retrieve it from pending_output field
        // This avoids the 1024 byte limit of promise_yield_resume
        if !env::promise_yield_resume(&data_id, &serde_json::to_vec(&response).unwrap()) {
            env::panic_str("Unable to resume execution promise");
        }
    }
}

#[cfg(test)]
mod who_the_on_chain_door_judges {
    //! The plan defines the identity a secret's condition is judged against
    //! (Phase 0, entry point 2): `user_account_id` = the transaction's SIGNER on
    //! this door, the payment key's owner over HTTPS. `request_execution` hands
    //! that identity to the worker as the `sender_id` of the
    //! `execution_requested` payload; the worker forwards it as
    //! `user_account_id` and the keystore validates the row's condition against
    //! it. This pins which account that is when the predecessor and the signer
    //! differ — a contract relaying a request a human signed. Should the plan
    //! move to the predecessor, the assertion flips with it: the payload
    //! already carries `predecessor_id`.
    use super::*;
    use near_sdk::test_utils::{accounts, get_logs, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    fn context(predecessor: AccountId, signer: AccountId, deposit: NearToken) -> VMContextBuilder {
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(predecessor)
            .signer_account_id(signer)
            .attached_deposit(deposit)
            .prepaid_gas(Gas::from_tgas(300));
        b
    }

    /// The `sender_id` inside the payload handed to the worker — the string
    /// the `execution_requested` event carries. Nested JSON is unescaped by
    /// parsing, never by string surgery.
    fn worker_payload_sender() -> String {
        for log in get_logs() {
            let Some(json) = log.strip_prefix("EVENT_JSON:") else { continue };
            let event: serde_json::Value = serde_json::from_str(json).expect("event is JSON");
            if event["event"] != "execution_requested" {
                continue;
            }
            fn find(v: &serde_json::Value) -> Option<String> {
                match v {
                    serde_json::Value::String(s) if s.contains("\"sender_id\"") => {
                        serde_json::from_str::<serde_json::Value>(s)
                            .ok()
                            .and_then(|p| p["sender_id"].as_str().map(str::to_string))
                    }
                    serde_json::Value::Object(m) => m.values().find_map(find),
                    serde_json::Value::Array(a) => a.iter().find_map(find),
                    _ => None,
                }
            }
            if let Some(s) = find(&event) {
                return s;
            }
        }
        panic!("no execution_requested event with a sender_id in the logs");
    }

    #[test]
    fn the_worker_is_handed_the_signer_to_judge_the_condition_against() {
        let owner = accounts(0);
        let operator = accounts(1);
        let deputy = accounts(2);
        let victim = accounts(3);
        testing_env!(context(owner.clone(), owner.clone(), NearToken::from_near(0)).build());
        let mut contract = Contract::new(owner, Some(operator), None, None);

        // A contract (the deputy) is the predecessor; a human (the victim) signed.
        testing_env!(context(deputy.clone(), victim.clone(), NearToken::from_near(1)).build());
        contract.request_execution(
            ExecutionSource::GitHub {
                repo: "https://github.com/out-layer/anything".to_string(),
                commit: "0000000000000000000000000000000000000000".to_string(),
                build_target: None,
            },
            None, // compile-only: the cheapest shape that still yields
            None,
            Some(SecretsReference { profile: "sec".to_string(), account_id: victim.clone() }),
            None,
            None,
            None,
        );
        assert_eq!(
            worker_payload_sender(),
            victim.to_string(),
            "the judged identity is the transaction's signer; the worker was handed someone else"
        );
    }
}

#[cfg(test)]
mod a_reference_the_contract_could_never_match {
    //! A hostile `secrets_ref` is refused cleanly, and every refusal names its
    //! reason. On this door the contract refuses a profile `store_secrets`
    //! would never have accepted, before yielding.
    use super::*;
    use near_sdk::test_utils::{accounts, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    fn request_with_profile(profile: &str) {
        let owner = accounts(0);
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(owner.clone()).signer_account_id(owner.clone())
            .attached_deposit(NearToken::from_near(0)).prepaid_gas(Gas::from_tgas(300));
        testing_env!(b.build());
        let mut contract = Contract::new(owner, Some(accounts(1)), None, None);
        let caller = accounts(2);
        let mut b2 = VMContextBuilder::new();
        b2.predecessor_account_id(caller.clone()).signer_account_id(caller.clone())
            .attached_deposit(NearToken::from_near(1)).prepaid_gas(Gas::from_tgas(300));
        testing_env!(b2.build());
        contract.request_execution(
            ExecutionSource::GitHub {
                repo: "https://github.com/out-layer/anything".to_string(),
                commit: "0".repeat(40),
                build_target: None,
            },
            None,
            None,
            Some(SecretsReference { profile: profile.to_string(), account_id: caller }),
            None,
            None,
            None,
        );
    }

    #[test]
    fn a_64_character_profile_is_accepted() {
        request_with_profile(&"p".repeat(64));
    }
    #[test]
    #[should_panic(expected = "'-' or '_' (got 10240 bytes)")]
    fn a_10_kb_profile_is_refused_naming_the_rule() {
        request_with_profile(&"p".repeat(10_240));
    }
    #[test]
    #[should_panic(expected = "secrets_ref.profile must be 1–64 bytes")]
    fn a_65_character_profile_is_refused() {
        request_with_profile(&"p".repeat(65));
    }
    #[test]
    #[should_panic(expected = "secrets_ref.profile must be 1–64 bytes")]
    fn an_empty_profile_is_refused() {
        request_with_profile("");
    }
    #[test]
    #[should_panic(expected = "'-' or '_' (it contains '/')")]
    fn a_profile_with_a_slash_is_refused_naming_the_character() {
        request_with_profile("sec/../author");
    }
    /// The verdict of a real `store_secrets` and of a real `request_execution`
    /// on the same profile, side by side: what one door refuses the other
    /// refuses, for the same reason, and what one stores the other can name.
    /// Through the public entry points, not the predicate — a predicate agrees
    /// with itself for free.
    #[test]
    fn the_door_and_the_store_agree_on_the_rule() {
        use std::panic::{catch_unwind, AssertUnwindSafe};
        fn reason(payload: Box<dyn std::any::Any + Send>) -> String {
            payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| payload.downcast_ref::<&str>().map(|s| s.to_string()))
                .unwrap_or_default()
        }
        fn store_verdict(profile: &str) -> Result<(), String> {
            catch_unwind(AssertUnwindSafe(|| {
                let owner = accounts(0);
                let mut b = VMContextBuilder::new();
                b.predecessor_account_id(owner.clone()).signer_account_id(owner.clone())
                    .attached_deposit(NearToken::from_near(0)).prepaid_gas(Gas::from_tgas(300));
                testing_env!(b.build());
                let mut contract = Contract::new(owner, Some(accounts(1)), None, None);
                let user = accounts(2);
                let mut b2 = VMContextBuilder::new();
                b2.predecessor_account_id(user.clone()).signer_account_id(user.clone())
                    .attached_deposit(NearToken::from_near(1)).prepaid_gas(Gas::from_tgas(300));
                testing_env!(b2.build());
                contract.store_secrets(
                    SecretAccessor::Repo { repo: "github.com/alice/project".to_string(), branch: None },
                    profile.to_string(),
                    "base64encodeddata".to_string(),
                    crate::types::AccessCondition::AllowAll,
                    None,
                );
            }))
            .map_err(reason)
        }
        fn door_verdict(profile: &str) -> Result<(), String> {
            catch_unwind(AssertUnwindSafe(|| request_with_profile(profile))).map_err(reason)
        }
        // A multi-byte letter is a letter (the charset rule is Unicode) but
        // counts by its bytes: 64 of them is 128 bytes, refused by both doors.
        let sixty_four_cyrillic = "ж".repeat(64);
        let thirty_two_cyrillic = "ж".repeat(32);
        let cases: [&str; 13] = [
            "sec", "a-b_c9", &"x".repeat(64), &thirty_two_cyrillic,
            "", "a/b", "a b", "a:b", "a(b", "a)b", &"x".repeat(65), &sixty_four_cyrillic, &"p".repeat(10_240),
        ];
        for profile in cases {
            let (store, door) = (store_verdict(profile), door_verdict(profile));
            match (&store, &door) {
                (Ok(()), Ok(())) => {}
                (Err(s), Err(d)) => {
                    // The reason is the parenthesised group right after the
                    // rule. The door adds a "; …" tail the store does not, and
                    // the mock wraps the message in `GuestPanic { … "…" }`, so
                    // the group ends at the first `)` followed by `;` or `"`.
                    let why = |m: &str| {
                        let rest = m.split_once(crate::secrets::PROFILE_RULE)?.1.trim_start();
                        let end = rest.find(");").or_else(|| rest.find(")\""))?;
                        Some(rest[..=end].to_string())
                    };
                    assert_eq!(why(s), why(d), "the two doors refuse {profile:?} for different reasons:\n  store: {s}\n  door:  {d}");
                    assert!(s.contains(crate::secrets::PROFILE_RULE) && d.contains(crate::secrets::PROFILE_RULE), "both name the rule");
                }
                _ => panic!("the doors disagree on {profile:?}: store={store:?} door={door:?}"),
            }
        }
    }
}


#[cfg(test)]
mod a_condition_past_the_bounds_is_not_stored {
    //! The keystore refuses to judge a condition with more than
    //! `MAX_ACCOUNT_PATTERNS` leaves, more than `MAX_ACCOUNT_PATTERN_BYTES` of
    //! pattern text, or more than `MAX_CHAIN_READ_LEAVES` leaves it can only
    //! answer by asking the chain; both store doors refuse to store one.
    use super::*;
    use crate::secrets::{MAX_ACCOUNT_PATTERNS, MAX_ACCOUNT_PATTERN_BYTES, MAX_CHAIN_READ_LEAVES};
    use crate::types::{AccessCondition, LogicOperatorV1};
    use near_sdk::test_utils::{accounts, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    fn contract_and_user() -> (Contract, AccountId) {
        let owner = accounts(0);
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(owner.clone()).signer_account_id(owner.clone())
            .attached_deposit(NearToken::from_near(0)).prepaid_gas(Gas::from_tgas(300));
        testing_env!(b.build());
        let contract = Contract::new(owner, Some(accounts(1)), None, None);
        let user = accounts(2);
        let mut b2 = VMContextBuilder::new();
        b2.predecessor_account_id(user.clone()).signer_account_id(user.clone())
            .attached_deposit(NearToken::from_near(1)).prepaid_gas(Gas::from_tgas(300));
        testing_env!(b2.build());
        (contract, user)
    }
    fn or_of_patterns(patterns: Vec<String>) -> AccessCondition {
        AccessCondition::Logic {
            operator: LogicOperatorV1::Or,
            conditions: patterns.into_iter().map(|pattern| AccessCondition::AccountPattern { pattern }).collect(),
        }
    }
    fn store(contract: &mut Contract, profile: &str, access: AccessCondition) {
        contract.store_secrets(
            SecretAccessor::Repo { repo: "github.com/alice/project".to_string(), branch: None },
            profile.to_string(),
            "base64encodeddata".to_string(),
            access,
            None,
        );
    }

    #[test]
    fn the_bounds_themselves_are_stored() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "leaves", or_of_patterns((0..MAX_ACCOUNT_PATTERNS).map(|i| format!("a{i}\\.near")).collect()));
        store(&mut contract, "bytes", or_of_patterns(vec!["a".repeat(MAX_ACCOUNT_PATTERN_BYTES / 2), "b".repeat(MAX_ACCOUNT_PATTERN_BYTES / 2)]));
    }

    #[test]
    #[should_panic(expected = "holds 17 AccountPattern leaves; at most 16 are judged")]
    fn one_leaf_past_the_count_is_refused_at_store() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "leaves", or_of_patterns((0..=MAX_ACCOUNT_PATTERNS).map(|i| format!("a{i}\\.near")).collect()));
    }

    #[test]
    #[should_panic(expected = "AccountPattern text is 4097 bytes in all; at most 4096 are judged")]
    fn one_byte_past_the_text_bound_is_refused_at_store() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "bytes", or_of_patterns(vec!["a".repeat(MAX_ACCOUNT_PATTERN_BYTES), "b".to_string()]));
    }

    #[test]
    #[should_panic(expected = "holds 17 AccountPattern leaves")]
    fn the_same_bound_holds_at_update_access() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "row", AccessCondition::AllowAll);
        contract.update_access(
            SecretAccessor::Repo { repo: "github.com/alice/project".to_string(), branch: None },
            "row".to_string(),
            or_of_patterns((0..=MAX_ACCOUNT_PATTERNS).map(|i| format!("a{i}\\.near")).collect()),
        );
    }

    /// One leaf of each kind the keystore can only answer by asking the chain.
    fn chain_reads(n: usize) -> AccessCondition {
        let kinds = [0, 1, 2, 3];
        AccessCondition::Logic {
            operator: LogicOperatorV1::Or,
            conditions: (0..n)
                .map(|i| match kinds[i % 4] {
                    0 => AccessCondition::NearBalance {
                        operator: crate::types::ComparisonOperatorV1::Gte,
                        value: NearToken::from_near(1),
                    },
                    1 => AccessCondition::FtBalance {
                        contract: accounts(3),
                        operator: crate::types::ComparisonOperatorV1::Gte,
                        value: NearToken::from_near(1),
                    },
                    2 => AccessCondition::NftOwned { contract: accounts(4), token_id: None },
                    _ => AccessCondition::DaoMember { dao_contract: accounts(5), role: "council".to_string() },
                })
                .collect(),
        }
    }

    #[test]
    fn five_chain_reads_are_stored() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "reads", chain_reads(MAX_CHAIN_READ_LEAVES));
    }

    #[test]
    #[should_panic(expected = "asks the chain 6 times; at most 5 such leaves are judged")]
    fn one_chain_read_past_the_bound_is_refused_at_store() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "reads", chain_reads(MAX_CHAIN_READ_LEAVES + 1));
    }

    /// A QUOTE is a door too. `estimate_storage_cost` is what a client calls
    /// to learn the deposit before it signs, so quoting a condition the store
    /// would refuse sends the client to sign a transaction that panics — and
    /// charges it the gas to find out. The rule is learned here instead.
    #[test]
    #[should_panic(expected = "asks the chain 6 times; at most 5 such leaves are judged")]
    fn a_quote_is_refused_for_a_condition_the_store_would_refuse() {
        let (contract, user) = contract_and_user();
        contract.estimate_storage_cost(
            SecretAccessor::Repo { repo: "github.com/alice/project".to_string(), branch: None },
            "reads".to_string(),
            user,
            "base64encodeddata".to_string(),
            chain_reads(MAX_CHAIN_READ_LEAVES + 1),
            None,
        );
    }

    /// The control: the quote still WORKS for a condition at the bound, so the
    /// row above is the bound refusing and not the quote being broken.
    #[test]
    fn a_quote_for_a_condition_at_the_bound_is_still_a_number() {
        let (contract, user) = contract_and_user();
        let cost = contract.estimate_storage_cost(
            SecretAccessor::Repo { repo: "github.com/alice/project".to_string(), branch: None },
            "reads".to_string(),
            user,
            "base64encodeddata".to_string(),
            chain_reads(MAX_CHAIN_READ_LEAVES),
            None,
        );
        assert!(cost.0 > 0, "a storable condition must still be priced");
    }

    #[test]
    #[should_panic(expected = "asks the chain 6 times")]
    fn the_chain_read_bound_holds_at_update_access_too() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "row", AccessCondition::AllowAll);
        contract.update_access(
            SecretAccessor::Repo { repo: "github.com/alice/project".to_string(), branch: None },
            "row".to_string(),
            chain_reads(MAX_CHAIN_READ_LEAVES + 1),
        );
    }

    /// A whitelist is answered from the condition itself: neither its size nor
    /// the NUMBER of whitelist leaves may count against the chain-read bound.
    /// Six of them would be refused if `Whitelist` ever joined that set.
    #[test]
    fn a_whitelist_asks_the_chain_nothing_however_many_there_are() {
        let (mut contract, _) = contract_and_user();
        let accounts_list: Vec<AccountId> =
            (0..200).map(|i| format!("a{i}.near").parse().unwrap()).collect();
        store(&mut contract, "wide", AccessCondition::Whitelist { accounts: accounts_list });
        store(&mut contract, "many", AccessCondition::Logic {
            operator: LogicOperatorV1::Or,
            conditions: (0..6)
                .map(|i| AccessCondition::Whitelist {
                    accounts: vec![format!("a{i}.near").parse().unwrap()],
                })
                .collect(),
        });
    }

    /// The counter walks `Not` and nested `Logic`. Without this, folding the
    /// `Not` arm into the free variants would leave every test green here
    /// while the keystore still refused the row — the two doors disagreeing
    /// about one condition, which is the failure this pair of bounds exists
    /// to prevent.
    #[test]
    #[should_panic(expected = "asks the chain 6 times")]
    fn chain_reads_under_not_are_counted() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "notted", AccessCondition::Not {
            condition: Box::new(chain_reads(MAX_CHAIN_READ_LEAVES + 1)),
        });
    }

    #[test]
    #[should_panic(expected = "asks the chain 6 times")]
    fn chain_reads_in_a_nested_logic_are_counted() {
        let (mut contract, _) = contract_and_user();
        let nested = AccessCondition::Logic {
            operator: LogicOperatorV1::And,
            conditions: vec![
                AccessCondition::Whitelist { accounts: vec![accounts(2)] },
                AccessCondition::Logic {
                    operator: LogicOperatorV1::Or,
                    conditions: vec![
                        chain_reads(3),
                        AccessCondition::Not { condition: Box::new(chain_reads(3)) },
                    ],
                },
            ],
        };
        store(&mut contract, "nested", nested);
    }

    /// The bound is on leaves, not on depth: five of them, however they are
    /// wrapped, are stored.
    #[test]
    fn five_chain_reads_are_stored_however_they_are_wrapped() {
        let (mut contract, _) = contract_and_user();
        store(&mut contract, "wrapped", AccessCondition::Not {
            condition: Box::new(AccessCondition::Logic {
                operator: LogicOperatorV1::Or,
                conditions: vec![chain_reads(2), AccessCondition::Not { condition: Box::new(chain_reads(3)) }],
            }),
        });
    }

}

/// Whether a pending request is stale: `STALE_AFTER_BLOCKS` past its admission
/// block, or, for a request admitted before `RequestMeta` existed,
/// `EXECUTION_TIMEOUT` past its admission timestamp.
pub(crate) fn is_stale(request_id: u64, admitted_at: u64) -> bool {
    match request_meta().get(&request_id) {
        Some(meta) => env::block_height() > meta.admitted_height + STALE_AFTER_BLOCKS,
        None => env::block_timestamp() > admitted_at + EXECUTION_TIMEOUT,
    }
}

