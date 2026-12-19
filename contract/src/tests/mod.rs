#[cfg(test)]
pub mod execution_tests;

#[cfg(test)]
pub mod secrets_tests;

#[cfg(test)]
pub mod refund_tests;

#[cfg(test)]
pub mod storage_deposit_tests;

#[cfg(test)]
use crate::*;
#[cfg(test)]
use near_sdk::test_utils::{accounts, VMContextBuilder};
#[cfg(test)]
use near_sdk::{testing_env, NearToken};

#[cfg(test)]
pub fn get_context(predecessor: AccountId, deposit: NearToken) -> VMContextBuilder {
    let mut builder = VMContextBuilder::new();
    builder
        .predecessor_account_id(predecessor)
        .attached_deposit(deposit);
    builder
}

#[cfg(test)]
pub fn setup_contract() -> Contract {
    let context = get_context(accounts(0), NearToken::from_near(0));
    testing_env!(context.build());

    Contract::new(accounts(0), Some(accounts(1)), None, None)
}

#[cfg(test)]
mod basic_tests {
    use super::*;

    #[test]
    fn test_initialization() {
        let contract = setup_contract();

        assert_eq!(contract.owner_id, accounts(0));
        assert_eq!(contract.operator_id, accounts(1));
        assert_eq!(contract.next_request_id, 0);
        assert!(!contract.paused);
        assert_eq!(contract.total_executions, 0);
        assert_eq!(contract.total_fees_collected, 0);
    }

    #[test]
    fn test_get_config() {
        let contract = setup_contract();
        let (owner, operator) = contract.get_config();

        assert_eq!(owner, accounts(0));
        assert_eq!(operator, accounts(1));
    }

    #[test]
    fn test_get_pricing() {
        let contract = setup_contract();
        let (base, per_inst, per_ms, per_compile_ms) = contract.get_pricing();

        assert_eq!(base.0, 1_000_000_000_000_000_000_000); // 0.001 NEAR
        assert_eq!(per_inst.0, 100_000_000_000_000); // 0.0000001 NEAR per million instructions
        assert_eq!(per_ms.0, 100_000_000_000_000_000); // 0.0001 NEAR per second (execution)
        assert_eq!(per_compile_ms.0, 100_000_000_000_000_000); // 0.0001 NEAR per second (compilation)
    }

    #[test]
    fn test_is_paused() {
        let contract = setup_contract();
        assert!(!contract.is_paused());
    }

    #[test]
    fn test_get_stats() {
        let contract = setup_contract();
        let (executions, fees) = contract.get_stats();

        assert_eq!(executions, 0);
        assert_eq!(fees.0, 0);
    }
}

#[cfg(test)]
mod admin_tests {
    use super::*;

    #[test]
    fn test_set_operator() {
        let mut contract = setup_contract();
        let new_operator = accounts(2);

        // Owner sets new operator
        let context = get_context(accounts(0), NearToken::from_near(0));
        testing_env!(context.build());

        contract.set_operator(new_operator.clone());

        let (_, operator) = contract.get_config();
        assert_eq!(operator, new_operator);
    }

    #[test]
    #[should_panic(expected = "Only governance")]
    fn test_set_operator_unauthorized() {
        let mut contract = setup_contract();

        // Not governance (a fresh contract is governed by its owner)
        let context = get_context(accounts(2), NearToken::from_near(0));
        testing_env!(context.build());

        contract.set_operator(accounts(3));
    }

    #[test]
    fn test_set_owner() {
        let mut contract = setup_contract();
        let new_owner = accounts(2);

        // Current owner sets new owner
        let context = get_context(accounts(0), NearToken::from_near(0));
        testing_env!(context.build());

        contract.set_owner(new_owner.clone());

        let (owner, _) = contract.get_config();
        assert_eq!(owner, new_owner);
    }

    #[test]
    fn test_set_paused() {
        let mut contract = setup_contract();

        // Owner pauses contract
        let context = get_context(accounts(0), NearToken::from_near(0));
        testing_env!(context.build());

        contract.set_paused(true);
        assert!(contract.is_paused());

        contract.set_paused(false);
        assert!(!contract.is_paused());
    }

    #[test]
    fn test_set_pricing() {
        let mut contract = setup_contract();

        // Owner updates pricing
        let context = get_context(accounts(0), NearToken::from_near(0));
        testing_env!(context.build());

        let new_base = U128(20_000_000_000_000_000_000_000);
        contract.set_pricing(Some(new_base), None, None, None, None, None, None, None);

        let (base, _, _, _) = contract.get_pricing();
        assert_eq!(base, new_base);
    }

    #[test]
    #[should_panic(expected = "Only owner can call this method")]
    fn test_set_paused_unauthorized() {
        let mut contract = setup_contract();

        // Non-owner tries to pause
        let context = get_context(accounts(2), NearToken::from_near(0));
        testing_env!(context.build());

        contract.set_paused(true);
    }
}

/// Storage-layout invariants.
///
/// Borsh has no schema evolution: it writes fields in declaration order and
/// enum variants as their ORDINAL, with no names and no length prefix. So an
/// upgrade that reorders an enum or appends a struct field does not fail to
/// compile and does not fail any behavioural test — it silently makes state
/// written by the previous contract unreadable, or reads it as something else.
///
/// These tests pin the two shapes that are already on chain.
#[cfg(test)]
mod subscription_plan_tests {
    use crate::payment::SubscriptionPlan;
    use crate::*;
    use near_sdk::test_utils::{accounts, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    fn ctx(predecessor: AccountId) -> VMContextBuilder {
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(predecessor)
            .attached_deposit(NearToken::from_near(0));
        b
    }

    fn plan(index: u8, name: &str, price_usd: u128, active: bool) -> SubscriptionPlan {
        SubscriptionPlan {
            index,
            name: name.to_string(),
            price_usd: U128(price_usd),
            active,
        }
    }

    fn contract_with_plans(plans: Vec<SubscriptionPlan>) -> Contract {
        testing_env!(ctx(accounts(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        c.set_subscription_plans(plans);
        c
    }

    /// The price list is the CONTRACT's, and a fresh deployment has none.
    ///
    /// Empty must sell nothing rather than everything: a deployment whose
    /// operator has not set prices yet has to refuse and hand the money back,
    /// not hand out a subscription at a price nobody chose.
    #[test]
    fn a_contract_starts_with_no_plans_and_therefore_sells_none() {
        testing_env!(ctx(accounts(0)).build());
        let c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        assert!(c.get_subscription_plans().is_empty());
    }

    #[test]
    fn the_owner_sets_the_price_list_and_it_reads_back() {
        let c = contract_with_plans(vec![
            plan(0, "starter", 10_000_000, true),
            plan(1, "pro", 50_000_000, true),
        ]);

        let read = c.get_subscription_plans();
        assert_eq!(read.len(), 2);
        assert_eq!(read[0].name, "starter");
        assert_eq!(read[0].price_usd.0, 10_000_000);
        assert!(read[1].active);
    }

    /// A withdrawn plan stays in the list. Removing the row would free its
    /// index, and an index is what a payment names.
    #[test]
    fn a_withdrawn_plan_keeps_its_index() {
        let c = contract_with_plans(vec![
            plan(0, "starter", 10_000_000, true),
            plan(1, "promo-nov", 5_000_000, false),
        ]);

        let promo = c
            .get_subscription_plans()
            .into_iter()
            .find(|p| p.index == 1)
            .expect("a withdrawn plan is still readable");
        assert!(!promo.active);
    }

    /// The trap this closes: a payment is signed before it lands. If index 1
    /// meant `promo` when the transaction was built and `pro` when it arrived,
    /// the payer buys something they did not choose, at a price they did not
    /// agree.
    #[test]
    #[should_panic(expected = "may not be repointed")]
    fn an_index_cannot_be_repointed_at_another_offer() {
        let mut c = contract_with_plans(vec![plan(1, "promo-nov", 5_000_000, true)]);
        testing_env!(ctx(accounts(0)).build());
        c.set_subscription_plans(vec![plan(1, "pro", 50_000_000, true)]);
    }

    /// Retiring a plan outright is allowed — that is an index disappearing, not
    /// one changing meaning.
    #[test]
    fn a_plan_may_be_dropped_from_the_list() {
        let mut c = contract_with_plans(vec![
            plan(0, "starter", 10_000_000, true),
            plan(1, "promo-nov", 5_000_000, true),
        ]);
        testing_env!(ctx(accounts(0)).build());
        c.set_subscription_plans(vec![plan(0, "starter", 10_000_000, true)]);

        assert_eq!(c.get_subscription_plans().len(), 1);
    }

    /// The price list is read on EVERY call — it lives in the contract's root
    /// state — so its size is a cost paid by users who are not buying anything.
    #[test]
    #[should_panic(expected = "at most 16 plans")]
    fn the_price_list_is_bounded() {
        let many: Vec<SubscriptionPlan> = (0..17)
            .map(|i| plan(i, &format!("plan-{i}"), 1_000_000, true))
            .collect();
        contract_with_plans(many);
    }

    #[test]
    #[should_panic(expected = "duplicate plan index")]
    fn two_plans_cannot_share_an_index() {
        contract_with_plans(vec![
            plan(3, "starter", 10_000_000, true),
            plan(3, "pro", 50_000_000, true),
        ]);
    }

    /// A free plan is a grant, and grants do not go through a payment path at
    /// all. A zero here would mean any transfer, however small, buys it.
    #[test]
    #[should_panic(expected = "has no price")]
    fn a_plan_must_cost_something() {
        contract_with_plans(vec![plan(0, "free", 0, true)]);
    }

    #[test]
    #[should_panic(expected = "Only owner")]
    fn only_the_owner_sets_prices() {
        testing_env!(ctx(accounts(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        testing_env!(ctx(accounts(2)).build());
        c.set_subscription_plans(vec![plan(0, "starter", 10_000_000, true)]);
    }
}

/// What a curated project charges, and what that does to admission.
mod project_pricing_tests {
    use crate::payment::{max_price, OperationPrice, ProjectPricing};
    use crate::*;
    use near_sdk::collections::UnorderedMap;
    use near_sdk::test_utils::{accounts, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    const PROJECT: &str = "connectors.outlayer.near/near-email";

    fn ctx(predecessor: AccountId, deposit: NearToken) -> VMContextBuilder {
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(predecessor).attached_deposit(deposit);
        b
    }

    fn op(operation: &str, price_usd: u128) -> OperationPrice {
        OperationPrice {
            operation: operation.to_string(),
            price_usd: U128(price_usd),
            developer_share_bp: 7_000,
        }
    }

    fn pricing(operations: Vec<OperationPrice>) -> ProjectPricing {
        ProjectPricing {
            author_account_id: accounts(3),
            operations,
        }
    }

    /// A contract with `PROJECT` registered and runnable. Built by writing the
    /// maps directly: `create_project` wants a storage deposit and a whole
    /// version flow, and none of that is what these tests are about.
    fn contract_with_project() -> Contract {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);

        let uuid = "p0000000000000001".to_string();
        c.projects.insert(
            &PROJECT.to_string(),
            &Project {
                uuid: uuid.clone(),
                owner: accounts(0),
                name: "near-email".to_string(),
                active_version: "v1".to_string(),
                created_at: 0,
                storage_deposit: 0,
            },
        );
        let mut versions = UnorderedMap::new(StorageKey::ProjectVersions {
            project_uuid: uuid.clone(),
        });
        versions.insert(
            &"v1".to_string(),
            &VersionInfo {
                source: CodeSource::WasmUrl {
                    url: "https://example.invalid/near-email.wasm".to_string(),
                    hash: "ab".to_string(),
                    build_target: None,
                },
                added_at: 0,
                storage_deposit: 0,
            },
        );
        c.project_versions.insert(&uuid, &versions);
        c
    }

    /// Call the project with a body naming `operation`, the one universal field.
    fn call_op(c: &mut Contract, operation: &str, attached_usd: Option<u128>) {
        call_body(
            c,
            Some(format!("{{\"operation\":\"{}\"}}", operation)),
            attached_usd,
        );
    }

    fn call_body(c: &mut Contract, input_data: Option<String>, attached_usd: Option<u128>) {
        c.request_execution(
            ExecutionSource::Project {
                project_id: PROJECT.to_string(),
                version_key: None,
            },
            Some(ResourceLimits::default()),
            input_data,
            None,
            None,
            None,
            Some(RequestParams {
                attached_usd: attached_usd.map(U128),
                ..Default::default()
            }),
        );
    }

    // ---- the price list itself -------------------------------------------

    /// Admission charges the dearest operation, so that number has to come out
    /// of the list rather than being written beside it.
    #[test]
    fn the_maximum_is_the_dearest_operation() {
        let p = pricing(vec![op("list", 0), op("send", 10_000), op("verify", 2_500)]);
        assert_eq!(max_price(&p), 10_000);
    }

    /// Every operation free is a real price list, and it admits a call that
    /// attaches nothing.
    #[test]
    fn an_all_free_list_costs_nothing() {
        assert_eq!(max_price(&pricing(vec![op("list", 0), op("read", 0)])), 0);
    }

    // ---- who may set it, and what it must look like -----------------------

    #[test]
    fn the_owner_prices_a_project_and_it_reads_back() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000), op("list", 0)]));

        let read = c.get_project_pricing(PROJECT.to_string()).expect("priced");
        assert_eq!(read.author_account_id, accounts(3));
        assert_eq!(read.operations.len(), 2);
        assert_eq!(c.get_project_max_price(PROJECT.to_string()).0, 10_000);
    }

    #[test]
    fn an_unpriced_project_reads_back_as_nothing() {
        let c = contract_with_project();
        assert!(c.get_project_pricing(PROJECT.to_string()).is_none());
        assert_eq!(c.get_project_max_price(PROJECT.to_string()).0, 0);
    }

    /// The price decides what a subscription's allowance may be spent against,
    /// so setting it is ours, not the project owner's.
    #[test]
    #[should_panic(expected = "Only owner can call this method")]
    fn a_stranger_cannot_price_a_project() {
        let mut c = contract_with_project();
        testing_env!(ctx(accounts(2), NearToken::from_near(0)).build());
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));
    }

    /// A price on a name nobody registered would start applying the day
    /// somebody else registered it.
    #[test]
    #[should_panic(expected = "does not exist")]
    fn an_unregistered_project_cannot_be_priced() {
        let mut c = contract_with_project();
        c.set_project_pricing("nobody.near/ghost".to_string(), pricing(vec![op("send", 1)]));
    }

    /// Which of the two applies would otherwise depend on lookup order.
    #[test]
    #[should_panic(expected = "duplicate operation")]
    fn one_operation_has_one_price() {
        let mut c = contract_with_project();
        c.set_project_pricing(
            PROJECT.to_string(),
            pricing(vec![op("send", 10_000), op("send", 1)]),
        );
    }

    #[test]
    #[should_panic(expected = "exceeding 10000")]
    fn an_author_cannot_be_owed_more_than_the_whole_price() {
        let mut c = contract_with_project();
        let mut p = pricing(vec![op("send", 10_000)]);
        p.operations[0].developer_share_bp = 10_001;
        c.set_project_pricing(PROJECT.to_string(), p);
    }

    /// The share is per OPERATION, and two operations of one project may split
    /// differently.
    ///
    /// Not a shape detail: the economics of sending mail and of moving money
    /// are not the same number, so one share per project would have to be wrong
    /// for at least one operation. The testnet connector relies on it — it
    /// carries different shares per operation precisely so a run proves the
    /// share is read per operation rather than applied as a constant.
    #[test]
    fn two_operations_of_one_project_can_split_differently() {
        let mut c = contract_with_project();
        let mut p = pricing(vec![op("send", 10_000), op("verify", 15_000)]);
        p.operations[0].developer_share_bp = 7_000;
        p.operations[1].developer_share_bp = 3_333;
        c.set_project_pricing(PROJECT.to_string(), p);

        let read = c.get_project_pricing(PROJECT.to_string()).expect("priced");
        assert_eq!(read.operations[0].developer_share_bp, 7_000);
        assert_eq!(read.operations[1].developer_share_bp, 3_333);
        assert_eq!(read.author_account_id, accounts(3), "one author, whatever the split");
    }

    /// "Priced at nothing" and "not priced" are the same state, and the second
    /// spelling of it is the one that stays.
    #[test]
    #[should_panic(expected = "remove_project_pricing")]
    fn an_empty_price_list_is_not_how_a_project_is_unpriced() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![]));
    }

    // ---- reading the operation -------------------------------------------

    /// The format, pinned. These vectors are the standard, and the coordinator
    /// and the worker run the same list against their own copies of the rule —
    /// three trivial parsers that must agree on every edge, not one shared
    /// function (the contract cannot depend on the crate the other two share,
    /// and it is the one that decides the money).
    #[test]
    fn the_operation_format_is_one_field_and_fails_closed() {
        use crate::payment::{operation_from_input, OperationError, MAX_PRICED_INPUT_BYTES};

        // The only accepted shape, and surrounding whitespace is trimmed.
        assert_eq!(
            operation_from_input(Some(r#"{"operation":"send"}"#)).unwrap(),
            "send"
        );
        assert_eq!(
            operation_from_input(Some(r#"{"operation":" send ","to":"a@b"}"#)).unwrap(),
            "send"
        );

        // Everything else refuses. None of these may default to an operation:
        // a defaulted operation is a defaulted PRICE, and the cheapest is the
        // one an attacker would pick.
        for (body, expected) in [
            (r#"{"to":"a@b"}"#, OperationError::Missing),
            (r#"{"operation":""}"#, OperationError::Missing),
            (r#"{"operation":"   "}"#, OperationError::Missing),
            (r#"{"operation":42}"#, OperationError::Missing),
            (r#"{"operation":null}"#, OperationError::Missing),
            (r#"{"operation":["send"]}"#, OperationError::Missing),
            // Nested does NOT count. One place, top level, or the format is a
            // convention again.
            (r#"{"input":{"operation":"send"}}"#, OperationError::Missing),
            ("not json at all", OperationError::NotJson),
            ("", OperationError::NotJson),
        ] {
            assert_eq!(
                operation_from_input(Some(body)),
                Err(expected),
                "body {body:?} must be refused"
            );
        }

        // No body at all is the same as an empty one.
        assert_eq!(operation_from_input(None), Err(OperationError::NotJson));

        // `op` is NOT accepted. The old near-email spelling is not the
        // standard, and silently honouring it would leave two field names in
        // circulation forever.
        assert_eq!(
            operation_from_input(Some(r#"{"op":"send"}"#)),
            Err(OperationError::Missing)
        );

        // Oversized is refused before it is parsed: parsing is linear in the
        // body and the caller's gas pays for it.
        let huge = format!(
            r#"{{"operation":"send","pad":"{}"}}"#,
            "x".repeat(MAX_PRICED_INPUT_BYTES)
        );
        assert!(matches!(
            operation_from_input(Some(&huge)),
            Err(OperationError::TooLarge { .. })
        ));
    }

    // ---- splitting what was paid ------------------------------------------

    /// The author's cut and the owner's are one decision, and they must add up.
    ///
    /// Returned together for that reason: computed apart, they can be derived
    /// from different numbers and quietly stop summing to what the caller
    /// actually paid — a shortfall nobody notices and an overpayment nobody can
    /// fund.
    #[test]
    fn a_payment_is_split_and_the_halves_add_up() {
        use crate::payment::{split_payment, Split};

        // A dollar at 40%: forty cents to the author, sixty to us.
        assert_eq!(
            split_payment(1_000_000, 4_000),
            Split { author_usd: 400_000, owner_usd: 600_000 }
        );

        // The two ends.
        assert_eq!(
            split_payment(10_000, 0),
            Split { author_usd: 0, owner_usd: 10_000 },
            "our own connectors keep the whole fee"
        );
        assert_eq!(
            split_payment(10_000, 10_000),
            Split { author_usd: 10_000, owner_usd: 0 }
        );

        // Rounding goes to the OWNER. A split that paid out more than came in
        // is a balance nobody can explain.
        let odd = split_payment(15_000, 3_333);
        assert_eq!(odd, Split { author_usd: 4_999, owner_usd: 10_001 });
        assert_eq!(odd.author_usd + odd.owner_usd, 15_000);

        // A share above 100% cannot make the author's half exceed the payment,
        // whatever a row says.
        assert_eq!(
            split_payment(10_000, 20_000),
            Split { author_usd: 10_000, owner_usd: 0 }
        );

        // The invariant, over a spread of values.
        for paid in [0u128, 1, 3, 999, 10_000, 15_000, 1_000_000] {
            for bp in [0u16, 1, 3_333, 4_000, 7_000, 9_999, 10_000] {
                let s = split_payment(paid, bp);
                assert_eq!(
                    s.author_usd + s.owner_usd,
                    paid,
                    "split of {paid} at {bp}bp must add up"
                );
                assert!(s.author_usd <= paid);
            }
        }
    }

    /// Change goes back to the caller, and only the price is ever split.
    ///
    /// Two refunds meet in one settlement and they answer to different people:
    /// the change is the caller's because they attached it, and the guest's
    /// `refund_usd` is the module's judgement about the work it did. Mixing
    /// them lets a module hand back money it was never paid.
    #[test]
    fn change_comes_back_and_only_the_price_is_split() {
        use crate::payment::settle_attached;

        // Exactly the price: nothing to return, everything to the developers.
        assert_eq!(settle_attached(10_000, 10_000, 0), (0, 10_000));

        // Over-attached: the difference comes back and the split is on the
        // PRICE, not on what was sent.
        assert_eq!(settle_attached(15_000, 10_000, 0), (5_000, 10_000));

        // The guest hands back part of the price as well — both refunds add.
        assert_eq!(settle_attached(15_000, 10_000, 4_000), (9_000, 6_000));

        // A guest cannot reach past the price into the caller's change. Asked
        // for more than the price, it returns the price and no more — the
        // 5_000 of change is returned because it was the caller's, not because
        // the guest gave it away.
        assert_eq!(settle_attached(15_000, 10_000, 99_999), (15_000, 0));

        // A free operation: whatever was attached is change.
        assert_eq!(settle_attached(7_000, 0, 0), (7_000, 0));

        // An UNPRICED project keeps the old meaning — the caller's attachment
        // IS the payment — which is what the caller passes as the price there.
        assert_eq!(settle_attached(3_000, 3_000, 1_000), (1_000, 2_000));

        // A price ABOVE what was attached. Admission cannot produce this, but
        // settlement can: the price is re-read from the table in the callback,
        // so an operation that got dearer while the execution was in flight
        // arrives here costing more than the caller sent. There is nothing to
        // return and nothing to subtract — every unit is chargeable, and the
        // subtraction that would go negative is the one this must never do.
        assert_eq!(settle_attached(10_000, 15_000, 0), (0, 10_000));

        // The same, with the guest also asking for money back: it may still
        // reach into what was attached, because all of it is the price now.
        assert_eq!(settle_attached(10_000, 15_000, 4_000), (4_000, 6_000));

        // Nothing is created or destroyed, over a spread. The price is NOT
        // clamped to what was attached — the case above is reachable, and
        // clamping it away here would be testing an assumption instead of the
        // function.
        for attached in [0u128, 1, 999, 10_000, 15_000, 1_000_000] {
            for price in [0u128, 1, 9_999, 10_000, 1_000_001, u128::MAX] {
                for guest in [0u128, 1, 5_000, u128::MAX / 2, u128::MAX] {
                    let (back, developers) = settle_attached(attached, price, guest);
                    assert_eq!(
                        back + developers,
                        attached,
                        "settling {attached} at price {price} with a {guest} guest refund must add up"
                    );
                    // Stated separately from the sum, because it is the
                    // question that matters: the contract can never hand back
                    // more than it was given, whatever a price row or a guest
                    // asks for.
                    assert!(
                        back <= attached,
                        "returned {back} of an attached {attached} at price {price}"
                    );
                }
            }
        }
    }

    // ---- admission --------------------------------------------------------

    /// The gate follows the PROJECT. A project with no price behaves exactly as
    /// before — no operation required, nothing attached.
    #[test]
    fn an_unpriced_project_is_callable_with_nothing_attached() {
        let mut c = contract_with_project();
        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        call_body(&mut c, None, None);
    }

    #[test]
    #[should_panic(expected = "attach at least that")]
    fn a_priced_operation_refuses_a_call_that_attaches_nothing() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000), op("list", 0)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        call_op(&mut c, "send", None);
    }

    /// The price is the OPERATION's, so a free one is free — the whole reason
    /// the operation is read here rather than charging the dearest.
    #[test]
    fn a_free_operation_costs_nothing_on_chain() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000), op("list", 0)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        call_op(&mut c, "list", None);
    }

    /// At least the price, and never less.
    ///
    /// Under-attaching is refused because the operation has a price and this is
    /// where it is taken.
    #[test]
    #[should_panic(expected = "attach at least that")]
    fn under_attaching_is_refused() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        c.user_stablecoin_balances.insert(&accounts(1), &1_000_000);
        call_op(&mut c, "send", Some(9_999));
    }

    /// Over-attaching is ALLOWED, and the excess comes back at settlement.
    ///
    /// It used to be refused, on the grounds that an exact amount removes the
    /// question of who returns the difference. The answer turned out to be
    /// already written: the callback re-reads the same `operation` to find the
    /// author's share, so it knows the price too, and the refund path it would
    /// use — a credit to the caller's stablecoin balance — is the one a guest's
    /// `refund_usd` already takes. Nothing new is looked up and no second copy
    /// of the price exists.
    ///
    /// What it buys: a caller no longer has to read the price list before every
    /// call, nor get it wrong when a price moves between the reading and the
    /// call.
    #[test]
    fn over_attaching_is_accepted_and_the_excess_is_taken_for_now() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        c.user_stablecoin_balances.insert(&accounts(1), &1_000_000);
        call_op(&mut c, "send", Some(15_000));

        // Admission takes what was attached; the callback is what hands the
        // difference back, and it has not run here.
        assert_eq!(
            c.user_stablecoin_balances.get(&accounts(1)).unwrap(),
            985_000,
            "admission takes what was attached, and settlement returns the change",
        );
    }

    #[test]
    fn attaching_the_operations_price_gets_in() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000), op("list", 0)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        c.user_stablecoin_balances.insert(&accounts(1), &1_000_000);
        call_op(&mut c, "send", Some(10_000));

        // And it was taken, not merely checked.
        assert_eq!(c.user_stablecoin_balances.get(&accounts(1)).unwrap(), 990_000);
    }

    /// An operation with no row is refused, never run for free. Otherwise
    /// naming an operation we never priced is how a caller runs our workers for
    /// nothing.
    #[test]
    #[should_panic(expected = "does not sell operation 'exfiltrate'")]
    fn an_unlisted_operation_is_refused_rather_than_free() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        call_op(&mut c, "exfiltrate", None);
    }

    /// A priced project called with no operation at all is refused before
    /// anything is charged or run.
    #[test]
    // Matched without the quoted field name: `env::panic_str` reaches the test
    // harness inside a Debug rendering, where the quotes are escaped.
    #[should_panic(expected = "is priced per operation")]
    fn a_priced_project_refuses_a_body_that_names_no_operation() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        call_body(&mut c, Some(r#"{"to":"a@b"}"#.to_string()), None);
    }

    /// Compile-only compiles and stops: no operation happens, so none is
    /// required and nothing is charged.
    #[test]
    fn compile_only_needs_no_operation() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        c.request_execution(
            ExecutionSource::Project {
                project_id: PROJECT.to_string(),
                version_key: None,
            },
            None, // no limits => compile-only
            None,
            None,
            None,
            None,
            None,
        );
    }

    /// Unpricing puts the project back where it started.
    #[test]
    fn removing_the_price_makes_the_project_free_again() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));
        c.remove_project_pricing(PROJECT.to_string());

        assert!(c.get_project_pricing(PROJECT.to_string()).is_none());
        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        call_body(&mut c, None, None);
    }

    /// The list the coordinator syncs prices from.
    ///
    /// Untested until now, and it is not a cosmetic view: a priced project this
    /// omits is one the coordinator never learns a price for, so it is charged
    /// on chain and given away over HTTPS. The bounds are the whole content —
    /// an unpaginated read stops answering once the table outgrows the gas
    /// ceiling, which fails in exactly the same direction.
    #[test]
    fn the_priced_project_list_pages_and_is_bounded() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        assert_eq!(c.get_priced_project_count(), 1);
        assert_eq!(c.get_priced_projects(None, None), vec![PROJECT.to_string()]);

        // Past the end is empty, not a panic: a caller sizing pages off the
        // count will ask for the page after the last one.
        assert!(c.get_priced_projects(Some(1), None).is_empty());
        assert!(c.get_priced_projects(Some(99), Some(10)).is_empty());

        // A caller naming no limit gets a page rather than the table, and one
        // naming a huge limit is capped instead of obeyed.
        assert_eq!(c.get_priced_projects(None, Some(0)).len(), 0);
        assert_eq!(c.get_priced_projects(None, Some(u64::MAX)).len(), 1);

        // Unpricing removes it from the list as well as from the lookup, so a
        // sync cannot keep charging for a price that was withdrawn.
        c.remove_project_pricing(PROJECT.to_string());
        assert_eq!(c.get_priced_project_count(), 0);
        assert!(c.get_priced_projects(None, None).is_empty());
    }

    // ---- settlement --------------------------------------------------------

    /// Run the callback over a request admission created.
    ///
    /// Admission only takes the money; every question about where it ENDS UP —
    /// change, the author's share, the refunds — is answered in the callback,
    /// so a test that stops at admission proves nothing about any of them.
    fn settle(c: &mut Contract, request_id: u64, guest_refund: Option<u64>) {
        let request = c
            .pending_requests
            .get(&request_id)
            .expect("nothing pending under that id");

        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        c.on_execution_response(
            request_id,
            request.sender_id.clone(),
            request.resolved_source.clone(),
            request.resource_limits.clone(),
            U128(request.payment),
            Ok(ExecutionResponse {
                success: true,
                output: None,
                error: None,
                resources_used: ResourceMetrics {
                    instructions: 0,
                    time_ms: 0,
                    compile_time_ms: None,
                },
                compilation_note: None,
                refund_usd: guest_refund,
                output_refused: None,
            }),
        );
    }

    /// The whole money story of one over-attached call, end to end.
    ///
    /// Admission takes what was sent, settlement returns the difference, and
    /// the split is computed on the PRICE. Held here rather than only in
    /// `settle_attached` because the pure function cannot show which of the two
    /// numbers the callback actually passes it.
    #[test]
    fn settling_returns_the_change_and_splits_only_the_price() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        c.user_stablecoin_balances.insert(&accounts(1), &1_000_000);
        call_op(&mut c, "send", Some(15_000));
        settle(&mut c, 0, None);

        assert_eq!(
            c.user_stablecoin_balances.get(&accounts(1)).unwrap(),
            990_000,
            "the caller pays the price, not what they attached"
        );
        // 7_000bp of the PRICE, not of the 15_000 that was sent.
        assert_eq!(c.developer_earnings.get(&accounts(3)).unwrap(), 7_000);
        assert_eq!(c.developer_earnings.get(&accounts(0)).unwrap(), 3_000);
    }

    /// Deleting a project mid-flight does not swallow the caller's money.
    ///
    /// The pricing row and the project are separate pieces of state, so an
    /// execution can arrive at settlement priced, chargeable, and with nobody
    /// left to credit. Keeping the money then would leave tokens on the
    /// contract that no balance and no earnings row accounts for — invisible,
    /// because nothing anyone can read would say they are missing.
    #[test]
    fn money_for_a_deleted_project_goes_back_to_the_caller() {
        let mut c = contract_with_project();
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        c.user_stablecoin_balances.insert(&accounts(1), &1_000_000);
        call_op(&mut c, "send", Some(10_000));
        assert_eq!(c.user_stablecoin_balances.get(&accounts(1)).unwrap(), 990_000);

        // The project goes away while the execution is in flight. Removed from
        // the map directly, the same way `contract_with_project` writes it:
        // `delete_project` derives the id from the caller, and this fixture's
        // project lives under a namespace that no test account can be.
        c.projects.remove(&PROJECT.to_string());

        settle(&mut c, 0, None);

        assert_eq!(
            c.user_stablecoin_balances.get(&accounts(1)).unwrap(),
            1_000_000,
            "with nobody to credit, the money is the caller's again"
        );
        assert!(
            c.developer_earnings.get(&accounts(3)).is_none(),
            "the author is not paid for a project that no longer exists"
        );
        assert!(c.developer_earnings.get(&accounts(0)).is_none());
    }

    fn a_run() -> ResourceMetrics {
        ResourceMetrics { instructions: 100_000_000, time_ms: 2_000, compile_time_ms: None }
    }

    /// Admit one priced call with exactly the compute estimate attached: no NEAR
    /// for an output's storage.
    fn admit_at_the_estimate(c: &mut Contract) {
        c.set_project_pricing(PROJECT.to_string(), pricing(vec![op("send", 10_000)]));
        let estimate = c.estimate_execution_cost(None, None, None).0;
        testing_env!(ctx(accounts(1), NearToken::from_yoctonear(estimate)).build());
        c.user_stablecoin_balances.insert(&accounts(1), &1_000_000);
        call_op(c, "send", Some(10_000));
        assert_eq!(c.user_stablecoin_balances.get(&accounts(1)).unwrap(), 990_000);
    }

    fn settle_with(c: &mut Contract, response: ExecutionResponse) -> Vec<String> {
        let request = c.pending_requests.get(&0).expect("nothing pending");
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        c.on_execution_response(
            0,
            request.sender_id.clone(),
            request.resolved_source.clone(),
            request.resource_limits.clone(),
            U128(request.payment),
            Ok(response),
        );
        near_sdk::test_utils::get_logs()
    }

    /// The worker's success stands when the payment cannot hold the output:
    /// the output is not stored and the run is resolved as a success.
    #[test]
    fn an_output_the_payment_cannot_hold_does_not_turn_a_success_into_a_failure() {
        let mut c = contract_with_project();
        admit_at_the_estimate(&mut c);

        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        // The mock cannot resume a yield: the call panics after it resolved and logged.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.submit_execution_output_and_resolve(
                0,
                ExecutionOutput::Text("x".repeat(2_000)),
                true,
                None,
                a_run(),
                None,
            )
        }));
        let logs = near_sdk::test_utils::get_logs();
        let request = c.pending_requests.get(&0).unwrap();
        assert!(!request.output_submitted, "the output is not stored");
        assert!(request.pending_output.is_none());
        assert!(
            logs.iter().any(|l| l.contains("success: true")),
            "resolved as the worker reported it: {logs:?}"
        );
    }

    /// A failed run whose output the payment cannot hold still settles as failed.
    #[test]
    fn a_failed_run_whose_output_cannot_be_held_stays_failed() {
        let mut c = contract_with_project();
        admit_at_the_estimate(&mut c);

        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        // The mock cannot resume a yield: the call panics after it resolved and logged.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.submit_execution_output_and_resolve(
                0,
                ExecutionOutput::Text("x".repeat(2_000)),
                false,
                Some("the guest failed".to_string()),
                a_run(),
                None,
            )
        }));
        let logs = near_sdk::test_utils::get_logs();
        assert!(logs.iter().any(|l| l.contains("success: false")), "{logs:?}");
    }

    /// The operation ran, so its price is paid when its output was refused:
    /// author and owner are credited as for any success, the caller keeps
    /// nothing back, the callback returns `null` and the event says why.
    #[test]
    fn a_priced_run_whose_output_was_refused_is_paid_for() {
        let mut c = contract_with_project();
        admit_at_the_estimate(&mut c);
        let cost = c.calculate_cost(&a_run());
        let reason = c.output_refusal(0, 2_000, cost).expect("the estimate cannot hold 2,000 bytes");
        assert!(reason.starts_with(OUTPUT_STORAGE_UNPAID), "{reason}");

        let logs = settle_with(
            &mut c,
            ExecutionResponse {
                success: true,
                output: None,
                error: None,
                resources_used: a_run(),
                compilation_note: None,
                refund_usd: None,
                output_refused: Some(reason.clone()),
            },
        );

        assert_eq!(c.user_stablecoin_balances.get(&accounts(1)).unwrap(), 990_000, "the price is paid");
        assert_eq!(c.developer_earnings.get(&accounts(3)).unwrap(), 7_000);
        assert_eq!(c.developer_earnings.get(&accounts(0)).unwrap(), 3_000);
        assert_eq!(c.total_fees_collected, cost, "the run's NEAR cost is charged as for any run");
        let event = logs
            .iter()
            .find(|l| l.starts_with("EVENT_JSON:") && l.contains("execution_completed"))
            .expect("an execution_completed event");
        let event: serde_json::Value = serde_json::from_str(&event["EVENT_JSON:".len()..]).unwrap();
        assert_eq!(event["data"][0]["success"], true);
        assert_eq!(event["data"][0]["error_message"], reason.as_str());
        assert!(
            logs.iter().any(|l| l.starts_with("Execution completed successfully. Output: none")),
            "the caller's contract receives no output: {logs:?}"
        );
    }

    /// The reason travels in the yield-resume payload, which holds 1024 bytes.
    #[test]
    fn a_refused_output_reason_fits_the_resume_payload() {
        let mut c = contract_with_project();
        admit_at_the_estimate(&mut c);
        let reason = c
            .output_refusal(0, crate::MAX_STORED_OUTPUT_BYTES, c.calculate_cost(&a_run()))
            .unwrap();
        let payload = serde_json::to_vec(&ExecutionResponse {
            success: true,
            output: None,
            error: None,
            resources_used: ResourceMetrics { instructions: u64::MAX, time_ms: u64::MAX, compile_time_ms: Some(u64::MAX) },
            compilation_note: None,
            refund_usd: None,
            output_refused: Some(reason),
        })
        .unwrap();
        assert!(payload.len() <= 1024, "{} bytes", payload.len());
    }
}

mod subscription_sale_tests {
    use crate::payment::{plan_for_sale, SubscriptionPlan};
    use near_sdk::json_types::U128;

    fn plan(index: u8, name: &str, price_usd: u128, active: bool) -> SubscriptionPlan {
        SubscriptionPlan {
            index,
            name: name.to_string(),
            price_usd: U128(price_usd),
            active,
        }
    }

    fn list() -> Vec<SubscriptionPlan> {
        vec![
            plan(0, "starter", 10_000_000, true),
            plan(1, "pro", 50_000_000, true),
            plan(2, "promo-nov", 5_000_000, false),
        ]
    }

    #[test]
    fn the_exact_price_buys_the_named_plan() {
        let plans = list();
        let sold = plan_for_sale(&plans, 0, 10_000_000).expect("exact payment buys it");
        assert_eq!(sold.name, "starter");
    }

    /// Overpaying buys the plan that was NAMED — not a bigger one from the
    /// catalogue. What the extra money buys is more of this plan, and that is
    /// worked out by the coordinator from the amount the event carries.
    ///
    /// The previous version of this test asserted `60_000_000 - price ==
    /// 50_000_000` and called it "the rest is change". That is a subtraction of
    /// two numbers: it never touched `ft_on_transfer`, never looked at what is
    /// returned to the payer, and would have passed whatever the contract did
    /// with the money. It sat next to a doc-comment promising change while the
    /// code kept everything, and said nothing.
    #[test]
    fn overpaying_still_buys_the_plan_that_was_named() {
        let plans = list();

        let sold = plan_for_sale(&plans, 0, 60_000_000).expect("more than enough");
        assert_eq!(sold.name, "starter", "the plan the payer asked for");
        assert_eq!(
            sold.index, 0,
            "and not the dearest one the money would have covered"
        );

        // Paying exactly buys it too — the boundary, since `plan_for_sale`
        // filters on `amount >= price`.
        assert!(plan_for_sale(&plans, 0, sold.price_usd.0).is_some());
        assert!(
            plan_for_sale(&plans, 0, sold.price_usd.0 - 1).is_none(),
            "a unit short buys nothing and is returned whole"
        );
    }

    /// A payment short of the named plan buys NOTHING and is returned whole.
    ///
    /// Deliberately unlike the coordinator's purchase endpoint, which sells the
    /// best plan the money covers. An API caller can be told and try again; a
    /// transfer that has landed can only be answered with the product or the
    /// money, and substituting a cheaper plan would be choosing for the payer.
    #[test]
    fn short_of_the_named_plan_buys_nothing() {
        assert!(plan_for_sale(&list(), 1, 10_000_000).is_none());
        assert!(plan_for_sale(&list(), 0, 9_999_999).is_none());
    }

    #[test]
    fn a_withdrawn_plan_cannot_be_bought_at_any_price() {
        assert!(plan_for_sale(&list(), 2, 5_000_000).is_none());
        assert!(plan_for_sale(&list(), 2, 1_000_000_000).is_none());
    }

    #[test]
    fn an_unknown_index_buys_nothing() {
        assert!(plan_for_sale(&list(), 9, 1_000_000_000).is_none());
    }

    /// A deployment with no price list sells nothing, however much arrives.
    #[test]
    fn an_empty_price_list_sells_nothing() {
        assert!(plan_for_sale(&[], 0, 1_000_000_000).is_none());
    }
}

mod subscription_purchase_path_tests {
    use crate::payment::{FtTransferAction, SubscriptionPlan};
    use crate::*;
    use near_sdk::test_utils::{accounts, get_logs, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    const TOKEN: &str = "usdc.test.near";

    fn ctx(predecessor: AccountId) -> VMContextBuilder {
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(predecessor)
            .attached_deposit(NearToken::from_near(0));
        b
    }

    fn token() -> AccountId {
        TOKEN.parse().unwrap()
    }

    /// A contract that sells `starter` at $10 and has a payment key to sell it
    /// for, when `with_key` is set.
    fn shop(with_key: bool) -> Contract {
        testing_env!(ctx(accounts(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        c.set_payment_token_contract(Some(token()));
        c.set_subscription_plans(vec![SubscriptionPlan {
            index: 0,
            name: "starter".to_string(),
            price_usd: U128(10_000_000),
            active: true,
        }]);

        if with_key {
            let blob = "encrypted".to_string();
            let mut buyer = ctx(accounts(1));
            testing_env!(buyer.build());
            let cost = c.estimate_storage_cost(
                SecretAccessor::System(SystemSecretType::PaymentKey),
                "1".to_string(),
                accounts(1),
                blob.clone(),
                types::AccessCondition::AllowAll,
                None,
            );
            testing_env!(buyer
                .attached_deposit(NearToken::from_yoctonear(cost.0))
                .build());
            c.store_secrets(
                SecretAccessor::System(SystemSecretType::PaymentKey),
                "1".to_string(),
                blob,
                types::AccessCondition::AllowAll,
                None,
            );
        }
        c
    }

    fn buy(c: &mut Contract, amount: u128, plan: u8) {
        testing_env!(ctx(token()).build());
        let msg = serde_json::to_string(&FtTransferAction::BuySubscription {
            nonce: 1,
            owner: Some(accounts(1)),
            plan,
        })
        .unwrap();
        c.ft_on_transfer(accounts(2), U128(amount), msg);
    }

    /// Each sale is recorded under its key with its own number, the plan and
    /// what was kept; a refused sale records nothing; a key's records older
    /// than the window go at its next sale.
    #[test]
    fn a_sale_is_recorded_under_its_key() {
        use crate::purchases::PURCHASE_RECORD_TTL_NS;
        let mut c = shop(true);
        buy(&mut c, 10_000_000, 0);
        buy(&mut c, 25_000_000, 0);
        let sold = c.get_subscription_purchases(accounts(1), 1);
        let seen: Vec<_> = sold.iter().map(|r| (r.seq, r.plan, r.paid_usd.0, r.payer.clone())).collect();
        assert_eq!(seen, vec![(0, 0, 10_000_000, accounts(2)), (1, 0, 25_000_000, accounts(2))]);
        assert!(c.get_subscription_purchases(accounts(1), 2).is_empty(), "another key sold nothing");

        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| buy(&mut c, 1, 0)));
        assert!(refused.is_err(), "too little for the plan");
        assert_eq!(c.get_subscription_purchases(accounts(1), 1).len(), 2);

        // A sale inside the window keeps the key's records; one past it drops
        // those older than the window, and keeps the younger.
        let buy_at = |c: &mut Contract, at: u64| {
            testing_env!(ctx(token()).block_timestamp(at).build());
            let msg = serde_json::to_string(&FtTransferAction::BuySubscription { nonce: 1, owner: Some(accounts(1)), plan: 0 }).unwrap();
            c.ft_on_transfer(accounts(2), U128(10_000_000), msg);
        };
        let seqs = |c: &Contract| c.get_subscription_purchases(accounts(1), 1).iter().map(|r| r.seq).collect::<Vec<_>>();
        let first = sold[0].sold_at;
        buy_at(&mut c, first + PURCHASE_RECORD_TTL_NS - 1);
        assert_eq!(seqs(&c), vec![0, 1, 2]);
        buy_at(&mut c, first + PURCHASE_RECORD_TTL_NS);
        assert_eq!(seqs(&c), vec![2, 3]);
    }

    /// A key takes at most `MAX_PURCHASES_PER_KEY` sales within the window;
    /// one more is refused, and is taken again once the window has passed.
    #[test]
    fn a_key_takes_a_bounded_number_of_sales_per_window() {
        use crate::purchases::{MAX_PURCHASES_PER_KEY, PURCHASE_RECORD_TTL_NS};
        let mut c = shop(true);
        for _ in 0..MAX_PURCHASES_PER_KEY {
            buy(&mut c, 10_000_000, 0);
        }
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| buy(&mut c, 10_000_000, 0)));
        assert!(refused.is_err());
        assert_eq!(c.get_subscription_purchases(accounts(1), 1).len(), MAX_PURCHASES_PER_KEY);

        let later = c.get_subscription_purchases(accounts(1), 1)[0].sold_at + PURCHASE_RECORD_TTL_NS;
        testing_env!(ctx(token()).block_timestamp(later).build());
        let msg = serde_json::to_string(&FtTransferAction::BuySubscription { nonce: 1, owner: Some(accounts(1)), plan: 0 }).unwrap();
        c.ft_on_transfer(accounts(2), U128(10_000_000), msg);
        assert_eq!(c.get_subscription_purchases(accounts(1), 1).len(), 1);
    }

    /// The whole point of the on-chain path: a purchase emits an EVENT and
    /// touches no encrypted blob. No yield, no worker, no keystore — which is
    /// why this is simpler than a top-up rather than a variation on it.
    #[test]
    fn a_paid_purchase_emits_the_event() {
        let mut c = shop(true);
        buy(&mut c, 10_000_000, 0);

        let logs = get_logs();
        let event = logs
            .iter()
            .find(|l| l.contains("SubscriptionPurchased"))
            .expect("a sale must tell the coordinator what was sold");

        assert!(event.contains("\"plan\":0"));
        assert!(event.contains("\"paid_usd\":\"10000000\""));
        // The payer is recorded separately from the owner: one wallet paying
        // for somebody else's agent is the ordinary case.
        assert!(event.contains(accounts(2).as_str()), "the payer is named");
        assert!(event.contains(accounts(1).as_str()), "so is whose key it is");
    }

    /// The event carries what was PAID, not what the plan costs.
    ///
    /// They are the same number at exact payment, which is why the test above
    /// cannot tell the two apart — and for a while they were not the same, and
    /// nothing said so: the event reported the plan's price while the contract
    /// kept the whole transfer, so an overpayment vanished. The coordinator
    /// scales the terms by this figure, so it decides what the customer gets.
    #[test]
    fn the_event_reports_the_amount_transferred_not_the_price() {
        let mut c = shop(true);
        buy(&mut c, 60_000_000, 0); // six times the $10 plan

        let logs = get_logs();
        let event = logs
            .iter()
            .find(|l| l.contains("SubscriptionPurchased"))
            .expect("a sale must tell the coordinator what was sold");

        assert!(
            event.contains("\"paid_usd\":\"60000000\""),
            "the event must carry the transfer, not the price: {event}"
        );
        assert!(
            !event.contains("\"paid_usd\":\"10000000\""),
            "reporting the price here is how the difference used to disappear"
        );
        assert!(
            event.contains("\"plan\":0"),
            "and it is still the plan the payer named, not a dearer one"
        );
    }

    /// Money for a key that does not exist buys nothing.
    ///
    /// The panic IS the refund: NEP-141 returns the full amount when
    /// `ft_on_transfer` fails, so refusing this way needs no arithmetic and
    /// cannot end in keeping somebody's money for nothing. The payer reads the
    /// reason in their own transaction outcome.
    #[test]
    #[should_panic(expected = "No payment key")]
    fn a_purchase_for_a_missing_key_is_refused() {
        let mut c = shop(false);
        buy(&mut c, 10_000_000, 0);
    }

    /// A subscription cannot be bought for a TRIAL key, and the reason is
    /// structural rather than a rule written here.
    ///
    /// A trial lives at nonce 0, in the coordinator's database only — it has no
    /// on-chain record, which is why `store_secrets` refuses to create one
    /// there at all (see `secrets_tests`). So the key this purchase requires
    /// can never exist, and the money goes back.
    ///
    /// Worth its own test because it is the obvious thing a trial user does
    /// next — "I like this, let me buy the subscription for my key" — and the
    /// answer has to be the whole payment back rather than a subscription
    /// granted onto a row that means something else. The route up from a trial
    /// is to create a real key first.
    #[test]
    #[should_panic(expected = "No payment key")]
    fn a_subscription_cannot_be_bought_for_a_trial_key() {
        let mut c = shop(true);

        // Same shop, same money, same live plan — the only difference is the
        // nonce, so nothing else can be what refuses it.
        testing_env!(ctx(token()).build());
        let msg = serde_json::to_string(&FtTransferAction::BuySubscription {
            nonce: 0,
            owner: Some(accounts(1)),
            plan: 0,
        })
        .unwrap();
        c.ft_on_transfer(accounts(2), U128(10_000_000), msg);
    }

    /// And nothing was told to the coordinator on the way out — a refusal that
    /// emitted the event would have the allowance granted for a payment that
    /// was handed straight back.
    #[test]
    fn a_refused_purchase_tells_the_coordinator_nothing() {
        let mut c = shop(false);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            buy(&mut c, 10_000_000, 0);
        }));
        assert!(result.is_err(), "a missing key must refuse");
        assert!(
            !get_logs().iter().any(|l| l.contains("SubscriptionPurchased")),
            "a refusal must not announce a sale"
        );
    }

    #[test]
    #[should_panic(expected = "No plan 0 on sale")]
    fn a_payment_short_of_the_plan_sells_nothing() {
        let mut c = shop(true);
        buy(&mut c, 9_999_999, 0);
    }

    #[test]
    #[should_panic(expected = "No plan 9 on sale")]
    fn an_unknown_plan_sells_nothing() {
        let mut c = shop(true);
        buy(&mut c, 10_000_000, 9);
    }

    /// A subscription is NOT a top-up: the money never becomes the key's
    /// balance, so it can never be withdrawn back out. Nothing in this path
    /// writes a balance anywhere, and this is what pins that.
    #[test]
    fn a_purchase_leaves_no_balance_anywhere() {
        let mut c = shop(true);
        buy(&mut c, 10_000_000, 0);

        assert_eq!(
            c.get_user_stablecoin_balance(accounts(1)).0,
            0,
            "a subscription must not land in a spendable balance"
        );
        assert_eq!(c.get_user_stablecoin_balance(accounts(2)).0, 0);
    }
}

mod state_compatibility_tests {
    use crate::*;
    use near_sdk::borsh;

    /// `SecretAccessor` is borsh-encoded inside `SecretKey`, which is a storage
    /// KEY. Change a variant's ordinal and every secret ever stored moves to a
    /// key nobody looks up: every payment key reads as "not found", and the
    /// secrets are unreachable rather than merely mis-typed.
    ///
    /// New variants go at the END. Always.
    #[test]
    fn secret_accessor_variant_ordinals_are_frozen() {
        let ordinal = |a: &SecretAccessor| borsh::to_vec(a).unwrap()[0];

        assert_eq!(
            ordinal(&SecretAccessor::Repo {
                repo: "github.com/a/b".to_string(),
                branch: None
            }),
            0
        );
        assert_eq!(
            ordinal(&SecretAccessor::WasmHash {
                hash: "aa".to_string()
            }),
            1
        );
        assert_eq!(
            ordinal(&SecretAccessor::Project {
                project_id: "a.near/b".to_string()
            }),
            2
        );
        // The one that matters most: every payment key on mainnet is stored
        // under this ordinal.
        assert_eq!(
            ordinal(&SecretAccessor::System(SystemSecretType::PaymentKey)),
            3,
            "moving System renames the storage key of every payment key in existence"
        );
    }

    /// `SystemSecretType` is borsh-encoded INSIDE `SecretAccessor::System`, so
    /// it is part of the same storage key. Inserting a variant before
    /// `PaymentKey` renumbers it and moves every payment key ever stored.
    ///
    /// New variants go at the END. Always.
    #[test]
    fn system_secret_type_variant_ordinals_are_frozen() {
        let ordinal = |t: &SystemSecretType| borsh::to_vec(t).unwrap()[0];

        assert_eq!(
            ordinal(&SystemSecretType::PaymentKey),
            0,
            "moving PaymentKey renames the storage key of every payment key in existence"
        );
    }

    /// `VersionInfo` is the borsh-encoded VALUE of `project_versions`. Appending
    /// a field — even an `Option`, which is one byte and looks harmless — leaves
    /// every entry written by an earlier contract one byte short, and borsh
    /// answers a short buffer with an error, not a default. Reading any existing
    /// project's versions would then panic.
    ///
    /// If this test fails, a field was added: move it to a side map instead.
    #[test]
    fn version_info_byte_layout_is_frozen() {
        let info = VersionInfo {
            source: CodeSource::WasmUrl {
                url: "https://x/y".to_string(),
                hash: "ab".to_string(),
                build_target: None,
            },
            added_at: 1,
            storage_deposit: 2,
        };

        let encoded = borsh::to_vec(&info).unwrap();

        // Built by hand from the field order, so a new field changes the length
        // and this test says so.
        let expected_len = 1                       // CodeSource variant (WasmUrl)
            + 4 + "https://x/y".len()              // url
            + 4 + "ab".len()                       // hash
            + 1                                    // build_target: None
            + 8                                    // added_at: u64
            + 16; // storage_deposit: u128
        assert_eq!(
            encoded.len(),
            expected_len,
            "VersionInfo grew a field — every version already on chain becomes undecodable"
        );

        let decoded: VersionInfo = borsh::from_slice(&encoded).unwrap();
        assert_eq!(decoded.added_at, 1);
        assert_eq!(decoded.storage_deposit, 2);
    }
}

/// The `ft_on_transfer` msg format.
#[cfg(test)]
mod ft_transfer_action_tests {
    use crate::payment::FtTransferAction;

    /// The existing actions must keep parsing byte-for-byte as before: every
    /// dashboard top-up and every deposit in flight uses them.
    #[test]
    fn the_older_actions_still_parse() {
        let top_up: FtTransferAction = near_sdk::serde_json::from_str(
            r#"{"action":"top_up_payment_key","nonce":3,"owner":"alice.near"}"#,
        )
        .unwrap();
        assert!(matches!(
            top_up,
            FtTransferAction::TopUpPaymentKey { nonce: 3, .. }
        ));

        let deposit: FtTransferAction =
            near_sdk::serde_json::from_str(r#"{"action":"deposit_balance"}"#).unwrap();
        assert!(matches!(deposit, FtTransferAction::DepositBalance));
    }
}

/// Storing a secret OWNED BY A WALLET while somebody else pays for it.
///
/// This is what lets an agent hold a credential without ever holding NEAR, and
/// what stops a stranger from planting one under an agent's public account. Both
/// halves are load-bearing, so both are tested against real signatures — a test
/// that fabricated one would be testing the test.
#[cfg(test)]
mod store_agent_secret_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    fn wallet() -> (SigningKey, String, AccountId) {
        // Fixed bytes rather than random: a failing test must fail the same way
        // twice, and nothing here depends on the key being unpredictable.
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey_hex = hex::encode(signing.verifying_key().to_bytes());
        let account: AccountId = pubkey_hex.parse().unwrap();
        (signing, format!("ed25519:{}", pubkey_hex), account)
    }

    /// What this door takes: a PROJECT, or a WASM hash. This is the project
    /// one, which most of the tests below use.
    ///
    /// It does NOT take a `Repo`. A secret for an agent is sealed to
    /// `project:{id}:{agent}` or `wasm_hash:{hash}:{agent}`, and a repository
    /// has no such seed to be sealed to — so a fixture using that shape would
    /// be a fixture nobody can copy.
    fn repo_accessor() -> SecretAccessor {
        SecretAccessor::Project {
            project_id: "author.near/connector".to_string(),
        }
    }

    /// The message the contract rebuilds. `binding` is the accessor's
    /// rendering — passed in rather than assumed, because a signature is
    /// specific to the accessor and a test that hid that would not be testing
    /// the thing.
    ///
    /// Built by the PRODUCTION function, not by a `format!` copied here. A test
    /// that rebuilt the message itself would sign whatever it believed the
    /// format to be and keep passing while the real one drifted — which is a
    /// signature covering less than it claims, held up by a test that cannot
    /// see it.
    fn sign(
        signing: &SigningKey,
        wallet_pubkey: &str,
        accessor: &SecretAccessor,
        profile: &str,
        data: &str,
        payer: &AccountId,
    ) -> String {
        let message = crate::secrets::secret_store_message(
            wallet_pubkey,
            accessor,
            profile,
            data,
            payer,
            None,
            &types::AccessCondition::AllowAll,
        );
        let mut hasher = Sha256::new();
        hasher.update(message.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        hex::encode(signing.sign(&hash).to_bytes())
    }

    /// One signature must name exactly one tuple — and the accessor may hold
    /// colons again.
    ///
    /// The fields are colon-joined, so a colon inside a variable field once
    /// moved a boundary: a signature over `(branch "main", profile "x:y")`
    /// produced byte-identical output to `(branch "main:x", profile "y")`, and
    /// the payer — who submits the call and did not sign it — could land the
    /// store under a different accessor of the same owner.
    ///
    /// The accessor is LENGTH-PREFIXED now, so its content cannot move
    /// anything, and the shapes that were briefly refused work again:
    /// `git@github.com:owner/repo` is an ordinary way to write a repository.
    /// `profile` is still required to be colon-free — it is the one variable
    /// field with no length in front, and on the signed path it is derived
    /// rather than supplied.
    #[test]
    fn the_length_prefix_lets_an_accessor_hold_colons_and_still_name_one_tuple() {
        use crate::secrets::{assert_profile_is_unambiguous, secret_store_message};

        let msg = |repo: &str, branch: &str, profile: &str| {
            secret_store_message(
                "ed25519:ab",
                &SecretAccessor::Repo {
                    repo: repo.to_string(),
                    branch: Some(branch.to_string()),
                },
                profile,
                "cipher",
                &"payer.near".parse().unwrap(),
                None,
                &types::AccessCondition::AllowAll,
            )
        };

        // The collision that started this. Same bytes before the prefix; two
        // different strings now, because the accessors are different lengths.
        assert_ne!(
            msg("github.com/o/r", "main", "x:y"),
            msg("github.com/o/r", "main:x", "y"),
            "a colon traded between accessor and profile must not produce one string",
        );

        // Every git spelling somebody might use makes its OWN message — which
        // is the claim worth testing, and the only one the length prefix is
        // responsible for. Asserting a constant four times, as this once did,
        // exercised the spellings not at all.
        let spellings = [
            "git@github.com:owner/repo",
            "https://github.com/owner/repo",
            "git.company.com:8443/owner/repo",
            "github.com/owner/repo",
        ];
        for (i, a) in spellings.iter().enumerate() {
            for b in spellings.iter().skip(i + 1) {
                assert_ne!(
                    msg(a, "main", "prod"),
                    msg(b, "main", "prod"),
                    "two different repositories must not sign the same message",
                );
            }
        }

        // And two accessors that differ only by where a colon sits still make
        // two different messages — the length is what says so.
        assert_ne!(
            msg("git@github.com:o/r", "main", "prod"),
            msg("git@github.com:o", "r:main", "prod"),
        );

        // The profile is the field still policed.
        assert!(std::panic::catch_unwind(|| {
            assert_profile_is_unambiguous("x:y")
        })
        .is_err(), "a colon in the profile must still be refused");
    }

    /// What the one remaining ban costs, measured rather than hoped for.
    ///
    /// Only `profile` is policed now, and a rule that refuses input is only as
    /// good as the list of real input it does NOT refuse. Every value here is a
    /// shape somebody uses; if one starts failing, a legitimate secret has
    /// become unstorable and whoever hits it will have no idea why.
    #[test]
    fn the_profile_rule_does_not_touch_anything_legitimate() {
        use crate::secrets::assert_profile_is_unambiguous;

        let agent = "a1b2c3d4".repeat(8);

        for profile in [
            // What the signed path actually passes.
            agent.as_str(),
            // What humans type on the paths that share this rule.
            "production", "default", "staging", "dev", "test-1",
            "prod-eu-west-1", "my_profile", "app.prod", "v1.2.3", "7", "",
            // Non-ASCII is not the rule's business.
            "производство", "本番",
        ] {
            assert_profile_is_unambiguous(profile);
        }
    }

    /// The refusal has to tell the holder of the credential what to change.
    ///
    /// Whoever hits it is mid-way through storing a secret, and "invalid field"
    /// would send them re-encrypting something that was never the problem.
    #[test]
    fn the_profile_refusal_names_the_field_the_value_and_the_way_out() {
        use crate::secrets::assert_profile_is_unambiguous;

        let err = std::panic::catch_unwind(|| {
            assert_profile_is_unambiguous("x:y")
        })
        .expect_err("a colon in the profile must be refused");
        let m = err
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| err.downcast_ref::<&str>().map(|s| s.to_string()))
            .expect("a panic message");

        assert!(m.contains("profile must not contain ':'"), "names the field: {m}");
        assert!(m.contains("x:y"), "shows the value: {m}");
        assert!(m.contains("64-character account"), "says what a profile is: {m}");
        assert!(m.contains("production"), "and gives an example: {m}");
    }

    /// A wasm hash is accepted; GitHub is not.
    ///
    /// The hash is NOT checked against anything, deliberately: there is nothing
    /// to check a commitment against, and a secret sealed to bytes that have
    /// not run yet is simply a secret waiting for them.
    #[test]
    fn a_wasm_hash_is_allowed() {
        let mut contract = setup_contract();
        let (signing, agent_pubkey, agent) = wallet();
        let payer = accounts(2);
        let hash_accessor = SecretAccessor::WasmHash { hash: "ab".repeat(32) };

        let sig = sign(&signing, &agent_pubkey, &hash_accessor, "prod", "cipher", &payer);
        testing_env!(get_context(payer.clone(), NearToken::from_near(1)).build());
        contract.store_agent_secret(
            agent_pubkey.clone(),
            hash_accessor.clone(),
            "prod".to_string(),
            "cipher".to_string(),
            types::AccessCondition::AllowAll,
            None,
            sig,
        );

        assert!(
            contract.get_secrets(hash_accessor, "prod".to_string(), agent).is_some(),
            "a hash nobody has deployed yet is still a hash the secret can be bound to",
        );
    }

    #[test]
    #[should_panic(expected = "GitHub repositories are not supported")]
    fn a_github_repo_is_refused() {
        let mut contract = setup_contract();
        let (signing, agent_pubkey, _) = wallet();
        let payer = accounts(2);
        let repo = SecretAccessor::Repo {
            repo: "github.com/o/r".to_string(),
            branch: Some("main".to_string()),
        };

        let sig = sign(&signing, &agent_pubkey, &repo, "prod", "cipher", &payer);
        testing_env!(get_context(payer, NearToken::from_near(1)).build());
        contract.store_agent_secret(
            agent_pubkey,
            repo,
            "prod".to_string(),
            "cipher".to_string(),
            types::AccessCondition::AllowAll,
            None,
            sig,
        );
    }

    /// Sign a DELETE, through the production message builder.
    fn sign_delete(
        signing: &SigningKey,
        agent_pubkey: &str,
        accessor: &SecretAccessor,
        profile: &str,
        payer: &AccountId,
    ) -> String {
        let message = crate::secrets::secret_delete_message(agent_pubkey, accessor, profile, payer);
        let mut hasher = Sha256::new();
        hasher.update(message.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        hex::encode(signing.sign(&hash).to_bytes())
    }

    /// Store an agent secret and hand back what a delete needs.
    fn stored_agent_secret(
        contract: &mut Contract,
        payer: &AccountId,
    ) -> (SigningKey, String, SecretAccessor, AccountId) {
        let (signing, agent_pubkey, agent) = wallet();
        let accessor = SecretAccessor::WasmHash { hash: "cd".repeat(32) };
        let sig = sign(&signing, &agent_pubkey, &accessor, "prod", "cipher", payer);
        testing_env!(get_context(payer.clone(), NearToken::from_near(1)).build());
        contract.store_agent_secret(
            agent_pubkey.clone(),
            accessor.clone(),
            "prod".to_string(),
            "cipher".to_string(),
            types::AccessCondition::AllowAll,
            None,
            sig,
        );
        (signing, agent_pubkey, accessor, agent)
    }

    /// The key that owns the secret authorises its removal.
    ///
    /// Without this the secret was permanent: the ordinary `delete_secrets`
    /// deletes under `owner = caller`, and no caller can ever be an implicit
    /// account whose key lives inside the keystore.
    #[test]
    fn the_agents_key_authorises_a_delete_and_the_owners_index_is_cleaned() {
        let mut contract = setup_contract();
        let payer = accounts(2);
        let (signing, agent_pubkey, accessor, agent) = stored_agent_secret(&mut contract, &payer);

        let del = sign_delete(&signing, &agent_pubkey, &accessor, "prod", &payer);
        testing_env!(get_context(payer, NearToken::from_near(0)).build());
        contract.delete_agent_secret(agent_pubkey, accessor.clone(), "prod".to_string(), del);

        assert!(
            contract.get_secrets(accessor, "prod".to_string(), agent.clone()).is_none(),
            "the secret must be gone"
        );
        // Read the index DIRECTLY: `list_user_secrets` filters out keys whose
        // secret is gone, so a dangling entry is invisible through it.
        assert!(
            contract
                .user_secrets_index
                .get(&agent)
                .map(|set| set.is_empty())
                .unwrap_or(true),
            "the OWNER's index must be cleaned — cleaning the submitter's instead \
             leaves an entry pointing at a secret that no longer exists",
        );
    }

    /// A PROJECT-scoped secret is removable too, and by its own signature.
    ///
    /// Every other delete test here runs on the WASM-hash fixture, which shares
    /// one code path — but the accessor is INSIDE the signed message, so the
    /// two are different signatures over different strings. The common case
    /// deserves its own arrangement rather than an argument by analogy, and
    /// what it proves is that the length-prefixed binding round-trips for a
    /// value holding a `/` and a `.`.
    #[test]
    fn a_project_scoped_agent_secret_is_removable() {
        let mut contract = setup_contract();
        let payer = accounts(2);
        let (signing, agent_pubkey, agent) = wallet();
        let accessor = repo_accessor();
        register_project(&mut contract);

        let sig = sign(&signing, &agent_pubkey, &accessor, "prod", "cipher", &payer);
        testing_env!(get_context(payer.clone(), NearToken::from_near(1)).build());
        contract.store_agent_secret(
            agent_pubkey.clone(),
            accessor.clone(),
            "prod".to_string(),
            "cipher".to_string(),
            types::AccessCondition::AllowAll,
            None,
            sig,
        );
        assert!(
            contract
                .get_secrets(accessor.clone(), "prod".to_string(), agent.clone())
                .is_some(),
            "the store must land for the delete to mean anything"
        );

        // The WASM fixture's signature must NOT open this one: same key, same
        // profile, same payer, different accessor.
        let wrong = sign_delete(
            &signing,
            &agent_pubkey,
            &SecretAccessor::WasmHash { hash: "cd".repeat(32) },
            "prod",
            &payer,
        );
        testing_env!(get_context(payer.clone(), NearToken::from_near(0)).build());
        assert!(
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                contract.delete_agent_secret(
                    agent_pubkey.clone(),
                    accessor.clone(),
                    "prod".to_string(),
                    wrong,
                );
            }))
            .is_err(),
            "a signature naming another accessor must not delete this secret"
        );

        let del = sign_delete(&signing, &agent_pubkey, &accessor, "prod", &payer);
        testing_env!(get_context(payer, NearToken::from_near(0)).build());
        contract.delete_agent_secret(agent_pubkey, accessor.clone(), "prod".to_string(), del);

        assert!(
            contract.get_secrets(accessor, "prod".to_string(), agent).is_none(),
            "the project-scoped secret must be gone"
        );
    }

    /// The storage deposit comes back, to the agent's account, and not to the
    /// account that paid it in and sent the delete.
    ///
    /// The row's deposit is its owner's, whoever submits. Asserted on the
    /// RECEIPT rather than on a balance, because a unit test's balances do not
    /// move — and a delete that quietly kept the deposit would pass every other
    /// test here, since the secret would still be gone.
    #[test]
    fn deleting_returns_the_storage_deposit_to_the_agent() {
        use near_sdk::mock::MockAction;
        use near_sdk::test_utils::get_created_receipts;

        let mut contract = setup_contract();
        let payer = accounts(2);
        let (signing, agent_pubkey, accessor, agent) = stored_agent_secret(&mut contract, &payer);

        // What the store actually locked up.
        let held = contract
            .get_secrets(accessor.clone(), "prod".to_string(), agent.clone())
            .expect("stored")
            .storage_deposit
            .0;
        assert!(held > 0, "the store must have taken a deposit for this to mean anything");

        let del = sign_delete(&signing, &agent_pubkey, &accessor, "prod", &payer);
        testing_env!(get_context(payer.clone(), NearToken::from_near(0)).build());
        contract.delete_agent_secret(agent_pubkey, accessor, "prod".to_string(), del);

        let transfers: Vec<(AccountId, u128)> = get_created_receipts()
            .into_iter()
            .flat_map(|r| {
                let to = r.receiver_id.clone();
                r.actions.into_iter().filter_map(move |a| match a {
                    MockAction::Transfer { deposit, .. } => Some((to.clone(), deposit.as_yoctonear())),
                    _ => None,
                })
            })
            .collect();
        assert_eq!(
            transfers,
            vec![(agent, held)],
            "the whole deposit goes to the agent's account; the submitter gets nothing",
        );
    }

    /// A payment key cannot be destroyed through the agent-secret door.
    ///
    /// An agent's payment key IS a secret under the agent's own account —
    /// accessor `System(PaymentKey)` — so a valid agent signature would have
    /// erased it from the chain. That bypasses `delete_payment_key`, the path
    /// the write-once rule names because the coordinator sees it, and bypasses
    /// the coordinator's refusal to delete an agent key at all, which exists
    /// because the balance behind it would be stranded.
    #[test]
    #[should_panic(expected = "delete it with delete_payment_key")]
    fn a_payment_key_cannot_be_destroyed_through_this_door() {
        let mut contract = setup_contract();
        let (signing, agent_pubkey, _) = wallet();
        let payer = accounts(2);
        let accessor = SecretAccessor::System(SystemSecretType::PaymentKey);

        let del = sign_delete(&signing, &agent_pubkey, &accessor, "1", &payer);
        testing_env!(get_context(payer, NearToken::from_near(0)).build());
        contract.delete_agent_secret(agent_pubkey, accessor, "1".to_string(), del);
    }

    /// The agent may remove its own secret, and that is deliberate.
    ///
    /// An agent that has finished with a credential should be able to take it
    /// out of the world rather than leaving it on chain because only somebody
    /// else could. Nothing in the method singles the agent out — it is simply
    /// another submitter the signature can name.
    #[test]
    fn the_agent_may_delete_its_own_secret() {
        let mut contract = setup_contract();
        let payer = accounts(2);
        let (signing, agent_pubkey, accessor, agent) = stored_agent_secret(&mut contract, &payer);

        let del = sign_delete(&signing, &agent_pubkey, &accessor, "prod", &agent);
        testing_env!(get_context(agent.clone(), NearToken::from_near(0)).build());
        contract.delete_agent_secret(agent_pubkey, accessor.clone(), "prod".to_string(), del);

        assert!(contract.get_secrets(accessor, "prod".to_string(), agent).is_none());
    }

    /// The two messages cannot be confused for one another.
    ///
    /// Checked at the level where it is actually decided — the strings — and
    /// not only through the handler. Behaviourally a store signature fails a
    /// delete because the two messages carry a different NUMBER of fields, so
    /// the handler test below would pass even if both used one domain. The
    /// domain is the part that has to keep holding when the shapes converge,
    /// which is exactly the change nobody would think to re-test.
    #[test]
    fn the_delete_domain_is_distinct_from_the_store_domain() {
        let (_, agent_pubkey, _) = wallet();
        let accessor = SecretAccessor::WasmHash { hash: "ab".repeat(32) };
        let payer: AccountId = "payer.near".parse().unwrap();

        let del = crate::secrets::secret_delete_message(&agent_pubkey, &accessor, "prod", &payer);
        let store = crate::secrets::secret_store_message(
            &agent_pubkey,
            &accessor,
            "prod",
            "cipher",
            &payer,
            None,
            &types::AccessCondition::AllowAll,
        );

        assert!(del.starts_with("delete_agent_secret:v1:"), "{del}");
        assert!(store.starts_with("store_secrets_for:v1:"), "{store}");
        assert_ne!(
            del.split(':').next(),
            store.split(':').next(),
            "one domain for both would make a signed store a signed deletion the day \
             the two message shapes ever line up",
        );
    }

    /// And through the handler: a store signature does not delete.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_store_signature_cannot_delete() {
        let mut contract = setup_contract();
        let payer = accounts(2);
        let (signing, agent_pubkey, accessor, _) = stored_agent_secret(&mut contract, &payer);

        let store_sig = sign(&signing, &agent_pubkey, &accessor, "prod", "cipher", &payer);
        testing_env!(get_context(payer, NearToken::from_near(0)).build());
        contract.delete_agent_secret(agent_pubkey, accessor, "prod".to_string(), store_sig);
    }

    /// A delete signed for one submitter cannot be sent by another.
    ///
    /// The signature names the payer, so it cannot be lifted off chain and
    /// replayed — and a replayed delete is not a rollback, it is a deletion at
    /// a moment somebody else chooses.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_delete_cannot_be_replayed_by_another_submitter() {
        let mut contract = setup_contract();
        let payer = accounts(2);
        let (signing, agent_pubkey, accessor, _) = stored_agent_secret(&mut contract, &payer);

        let del = sign_delete(&signing, &agent_pubkey, &accessor, "prod", &payer);
        testing_env!(get_context(accounts(3), NearToken::from_near(0)).build());
        contract.delete_agent_secret(agent_pubkey, accessor, "prod".to_string(), del);
    }

    /// The accessor is part of what the signature authorises.
    ///
    /// Without it, a payer holding a signed call could store the same bytes
    /// under a different accessor. Nothing leaks — the ciphertext is sealed to
    /// one project's seed — but the authorisation would be resting on that
    /// second fact rather than on itself.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_signature_does_not_carry_over_to_another_accessor() {
        let (signing, wallet_pubkey, _) = wallet();
        let mut ctx = get_context(accounts(1), NearToken::from_near(1));
        testing_env!(ctx.build());
        let mut contract = Contract::new(accounts(0), Some(accounts(0)), None, None);

        let data = "Y2lwaGVy".to_string();
        // Signed for the Repo accessor these tests use…
        let signature = sign(&signing, &wallet_pubkey, &repo_accessor(), "profile", &data, &accounts(1));

        testing_env!(ctx.attached_deposit(NearToken::from_near(1)).build());
        // …and sent with a different one. Another PROJECT, which is the
        // realistic attempt: moving a signed secret to a project the signer
        // does not own.
        contract.store_agent_secret(
            wallet_pubkey,
            SecretAccessor::Project {
                project_id: "someone-else.near/app".to_string(),
            },
            "profile".to_string(),
            data,
            types::AccessCondition::AllowAll,
            None,
            signature,
        );
    }

    /// The same accessor `store` writes under — see [`repo_accessor`].
    fn project() -> SecretAccessor {
        SecretAccessor::Project {
            project_id: "author.near/connector".to_string(),
        }
    }

    /// Register the project these fixtures address.
    ///
    /// A `Project` accessor is checked against the projects map — a secret
    /// cannot be stored against one that does not exist — so a test using the
    /// accessor this door takes has to put the project there first. Written
    /// straight into the map: `create_project` wants a storage deposit and a
    /// version flow, and neither is what these tests are about.
    fn register_project(contract: &mut Contract) {
        let uuid = "p0000000000000009".to_string();
        contract.projects.insert(
            &"author.near/connector".to_string(),
            &Project {
                uuid,
                owner: accounts(0),
                name: "connector".to_string(),
                active_version: "v1".to_string(),
                created_at: 0,
                storage_deposit: 0,
            },
        );
    }

    fn store(
        contract: &mut Contract,
        payer: AccountId,
        wallet_pubkey: &str,
        profile: &str,
        data: &str,
        signature: String,
    ) {
        register_project(contract);
        testing_env!(get_context(payer, NearToken::from_near(1)).build());
        contract.store_agent_secret(
            wallet_pubkey.to_string(),
            project(),
            profile.to_string(),
            data.to_string(),
            types::AccessCondition::AllowAll,
            None,
            signature,
        );
    }

    /// The point of the method: the WALLET owns the secret, the CALLER only pays.
    #[test]
    fn the_wallet_owns_it_and_the_caller_merely_pays() {
        let mut contract = setup_contract();
        let (signing, wallet_pubkey, wallet_account) = wallet();
        let payer = accounts(2);
        let sig = sign(&signing, &wallet_pubkey, &repo_accessor(), &wallet_account.to_string(), "cipher", &payer);

        store(&mut contract, payer.clone(), &wallet_pubkey, &wallet_account.to_string(), "cipher", sig);

        let stored = contract.get_secrets(project(), wallet_account.to_string(), wallet_account.clone());
        assert!(
            stored.is_some(),
            "the secret must be owned by the wallet, not by whoever paid"
        );
        assert!(
            contract
                .get_secrets(project(), wallet_account.to_string(), payer)
                .is_none(),
            "and must NOT be owned by the payer"
        );
    }

    /// The owner is the KEY's account, and a named account holding the same key
    /// is a different party.
    ///
    /// A human can hold one ed25519 key as a full-access key on `user.near` AND
    /// as the wallet key here. Those are two identities, not one: this method
    /// does not take an owner, it derives `hex(pubkey)` — so the secret lands in
    /// the implicit account's namespace and nowhere else. `user.near` cannot be
    /// named as the owner, which is what makes "store a secret for another user"
    /// impossible rather than merely guarded.
    ///
    /// The same fact is a trap for the person who owns both: a secret stored
    /// this way is NOT readable by a job running as `user.near`, because the
    /// keystore's rule requires the profile to equal the caller. Pinned from
    /// both ends — here, that the row is only under the derived account; and in
    /// the keystore, that a named caller is refused a profile of this shape.
    #[test]
    fn the_owner_is_the_keys_account_and_not_a_named_one_holding_the_same_key() {
        let mut contract = setup_contract();
        let (signing, wallet_pubkey, wallet_account) = wallet();
        let payer = accounts(2);

        // The account a key derives is its hex, and nothing else.
        let raw_hex = wallet_pubkey.strip_prefix("ed25519:").expect("test key is ed25519");
        assert_eq!(
            wallet_account.to_string(),
            raw_hex,
            "the derived owner must be the key itself, in hex"
        );

        let sig = sign(&signing, &wallet_pubkey, &repo_accessor(), &wallet_account.to_string(), "cipher", &payer);
        store(&mut contract, payer, &wallet_pubkey, &wallet_account.to_string(), "cipher", sig);

        // A named account that holds this very key owns nothing here. There is
        // no argument through which it could have been named.
        let named: AccountId = "user.near".parse().unwrap();
        assert!(
            contract
                .get_secrets(project(), wallet_account.to_string(), named)
                .is_none(),
            "a named account must never own a secret stored through this door",
        );

        // And the row is where the derivation says it is.
        assert!(contract
            .get_secrets(project(), wallet_account.to_string(), wallet_account)
            .is_some());
    }

    /// A signature over other content must not carry this content. Otherwise a
    /// valid signature seen once would authorise storing anything.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_signature_over_different_content_is_refused() {
        let mut contract = setup_contract();
        let (signing, wallet_pubkey, wallet_account) = wallet();
        let payer = accounts(2);
        let sig = sign(&signing, &wallet_pubkey, &repo_accessor(), &wallet_account.to_string(), "cipher", &payer);

        store(&mut contract, payer, &wallet_pubkey, &wallet_account.to_string(), "OTHER cipher", sig);
    }

    /// Another wallet's signature buys nothing: an agent account is public, and
    /// this is what stops a stranger planting a credential under it.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_signature_by_another_wallet_is_refused() {
        let mut contract = setup_contract();
        let (_, wallet_pubkey, wallet_account) = wallet();
        let stranger = SigningKey::from_bytes(&[9u8; 32]);
        let payer = accounts(2);
        let sig = sign(&stranger, &wallet_pubkey, &repo_accessor(), &wallet_account.to_string(), "cipher", &payer);

        store(&mut contract, payer, &wallet_pubkey, &wallet_account.to_string(), "cipher", sig);
    }

    /// The signed message binds the PAYER, so the pair (data, signature) that
    /// stays on chain forever cannot be replayed by anyone else. Without this a
    /// stranger could re-file an OLD ciphertext over a rotated credential.
    /// `store_wallet_policy` binds its caller for the same reason — see
    /// `store_wallet_policy_tests`.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_signature_made_for_one_payer_cannot_be_replayed_by_another() {
        let mut contract = setup_contract();
        let (signing, wallet_pubkey, wallet_account) = wallet();
        let sig = sign(&signing, &wallet_pubkey, &repo_accessor(), &wallet_account.to_string(), "cipher", &accounts(2));

        // Same everything, different sender.
        store(&mut contract, accounts(3), &wallet_pubkey, &wallet_account.to_string(), "cipher", sig);
    }

    /// A payment key cannot be created OR rewritten through this door.
    ///
    /// The shared body's write-once rule was assumed to cover this entry point,
    /// and it does not: it refuses a REWRITE, so the FIRST store went through.
    /// This test passed on that second iteration and read as if the door were
    /// shut. It is shut now, at the door — payment keys are created by their
    /// owner through `store_secrets`, never here.
    #[test]
    #[should_panic(expected = "A payment key is not an agent secret")]
    fn a_payment_key_cannot_be_created_or_rewritten_through_this_door() {
        let mut contract = setup_contract();
        let (signing, wallet_pubkey, wallet_account) = wallet();
        let payer = accounts(2);

        for data in ["blob-v1", "blob-v2"] {
            let sig = sign(
                &signing,
                &wallet_pubkey,
                &SecretAccessor::System(SystemSecretType::PaymentKey),
                "1",
                data,
                &payer,
            );
            testing_env!(get_context(payer.clone(), NearToken::from_near(1)).build());
            contract.store_agent_secret(
                wallet_pubkey.clone(),
                SecretAccessor::System(SystemSecretType::PaymentKey),
                "1".to_string(),
                data.to_string(),
                types::AccessCondition::AllowAll,
                None,
                sig,
            );
        }
        let _ = wallet_account;
    }

    /// A secp256k1 wallet key addresses EVM or Bitcoin and has no NEAR account,
    /// so there is no owner to derive. Refused rather than answered with an
    /// invented account.
    #[test]
    #[should_panic(expected = "Only an ed25519 wallet key has a NEAR account")]
    fn a_secp256k1_wallet_key_has_no_near_account() {
        let mut contract = setup_contract();
        let pubkey = format!("secp256k1:{}", hex::encode([2u8; 33]));

        store(&mut contract, accounts(2), &pubkey, "profile", "cipher", hex::encode([0u8; 64]));
    }
}


/// What a policy signature may and may not do.
///
/// `store_wallet_policy` verified a signature over the BARE
/// `sha256(encrypted_data)` — no domain, no caller. Every wallet signature in
/// this system has that shape, and the strings are public: a
/// `store_agent_secret` transaction carries the parts of its message and the
/// signature itself in its arguments. So a stranger could rebuild that message,
/// lift the signature, and file it here as a policy — becoming the controller
/// of somebody else's wallet policy and locking its owner out of the slot,
/// permanently, for the price of a storage deposit.
///
/// Demonstrated against the live testnet contract before it was closed, which
/// is why these tests exist in this shape: they are the two halves of that
/// attack, refused.
mod store_wallet_policy_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use sha2::{Digest, Sha256};

    /// A deadline every test context is before (2100-01-01).
    const VALID_UNTIL: u64 = 4_102_444_800;

    fn wallet() -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let pubkey_hex = hex::encode(signing.verifying_key().to_bytes());
        (signing, format!("ed25519:{}", pubkey_hex))
    }

    /// The keystore's signature for one write: `version` is the one the write
    /// stores, `locked` the new policy's flag as the keystore read it.
    fn sign_policy(
        signing: &SigningKey,
        pubkey: &str,
        data: &str,
        caller: &AccountId,
        version: u64,
        locked: bool,
    ) -> String {
        sign_policy_unfreezing(signing, pubkey, data, caller, version, locked, false)
    }

    /// The text a refused call panicked with.
    fn refusal<T>(outcome: std::thread::Result<T>, what: &str) -> String {
        let panic = outcome.err().unwrap_or_else(|| panic!("{what}"));
        panic
            .downcast_ref::<String>()
            .cloned()
            .or_else(|| panic.downcast_ref::<&str>().map(|s| s.to_string()))
            .expect("a panic message")
    }

    fn sign_policy_unfreezing(
        signing: &SigningKey,
        pubkey: &str,
        data: &str,
        caller: &AccountId,
        version: u64,
        locked: bool,
        unfreeze: bool,
    ) -> String {
        let message = crate::wallet::policy_store_message(pubkey, version, locked, unfreeze, VALID_UNTIL, data, caller);
        let mut hasher = Sha256::new();
        hasher.update(message.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        hex::encode(signing.sign(&hash).to_bytes())
    }

    fn store(
        contract: &mut Contract,
        caller: AccountId,
        pubkey: &str,
        data: &str,
        signature: String,
        version: u64,
        locked: bool,
    ) {
        testing_env!(get_context(caller, NearToken::from_near(1)).build());
        contract.store_wallet_policy(pubkey.to_string(), data.to_string(), signature, version, locked, VALID_UNTIL, None, None);
    }

    /// Sign and store in one go, as the honest path does.
    fn write(
        contract: &mut Contract,
        signing: &SigningKey,
        pubkey: &str,
        data: &str,
        caller: &AccountId,
        version: u64,
        locked: bool,
    ) {
        let sig = sign_policy(signing, pubkey, data, caller, version, locked);
        store(contract, caller.clone(), pubkey, data, sig, version, locked);
    }

    /// Byte for byte, so the keystore's copy has something to be compared
    /// against. The two sides never compare notes at run time — a drift shows
    /// up only as signatures the contract rejects.
    #[test]
    fn the_policy_store_message_format_is_pinned() {
        let caller: AccountId = "alice.near".parse().unwrap();
        assert_eq!(
            crate::wallet::policy_store_message("ed25519:ab", 3, true, false, 1_700_000_000, "Y2lwaGVy", &caller),
            "store_wallet_policy:v3:ed25519:ab:3:1:0:1700000000:8:Y2lwaGVy:alice.near"
        );
        assert_eq!(
            crate::wallet::policy_store_message("ed25519:ab", 1, false, true, 1_700_000_000, "Y2lwaGVy", &caller),
            "store_wallet_policy:v3:ed25519:ab:1:0:1:1700000000:8:Y2lwaGVy:alice.near"
        );
    }

    /// The domain comes first, and no transaction can wear that preimage.
    ///
    /// The first four bytes of a borsh transaction are the u32 length of
    /// `signer_id`, and an account id is at most 64 bytes. `stor` reads as
    /// about 1.9 billion.
    #[test]
    fn the_policy_preimage_cannot_be_a_transaction() {
        let caller: AccountId = "alice.near".parse().unwrap();
        let message = crate::wallet::policy_store_message("ed25519:ab", 1, false, false, 1_700_000_000, "data", &caller);
        assert!(message.starts_with("store_wallet_policy:v3:"));
        let first = u32::from_le_bytes(message.as_bytes()[..4].try_into().unwrap());
        assert!(first > 64, "no account id is that long, so this is not a tx");
    }

    /// The whole finding, as a test: an agent-secret signature is not a policy.
    ///
    /// The message is rebuilt exactly as `store_agent_secret` would — the same
    /// production function — and signed by the wallet's own key, which is what
    /// makes this the real attack rather than a mangled one. It must be
    /// refused because the DOMAIN differs, not because the bytes happen to.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn an_agent_secret_signature_cannot_store_a_policy() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let victim_payer: AccountId = "author.near".parse().unwrap();

        let lifted = crate::secrets::secret_store_message(
            &pubkey,
            &SecretAccessor::Project { project_id: "author.near/connector".to_string() },
            "profile",
            "cipher",
            &victim_payer,
            None,
            &types::AccessCondition::AllowAll,
        );
        let mut hasher = Sha256::new();
        hasher.update(lifted.as_bytes());
        let hash: [u8; 32] = hasher.finalize().into();
        let signature = hex::encode(signing.sign(&hash).to_bytes());

        // A stranger files the lifted pair as a policy.
        store(&mut contract, accounts(3), &pubkey, &lifted, signature, 1, false);
    }

    /// A policy signature is good for ONE sender.
    ///
    /// Even a genuine policy signature, lifted from the chain, does nothing in
    /// anyone else's hands — which is what stops the squat that the domain
    /// alone would still allow between two policy stores.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_policy_signature_cannot_be_sent_by_another_account() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let signature = sign_policy(&signing, &pubkey, "Y2lwaGVy", &accounts(2), 1, false);

        store(&mut contract, accounts(3), &pubkey, "Y2lwaGVy", signature, 1, false);
    }

    /// And the honest path still works: the account named in the signature
    /// stores the policy it signed for.
    #[test]
    fn the_named_caller_stores_the_policy_it_signed_for() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let signature = sign_policy(&signing, &pubkey, "Y2lwaGVy", &accounts(2), 1, false);

        store(&mut contract, accounts(2), &pubkey, "Y2lwaGVy", signature, 1, false);

        assert!(contract.has_wallet_policy(pubkey));
    }

    /// An existing policy survives the new signature format and can still be
    /// updated by its controller.
    ///
    /// This is the question the change actually raises: the ENTRY format did
    /// not move — `owner`, `encrypted_data`, `frozen`, `updated_at`,
    /// `storage_deposit` — and no read path verifies a signature, so a policy
    /// stored before the change keeps working. What needed a signature was
    /// always the write, and this exercises a write on top of an existing
    /// entry: same wallet, same controller, new blob.
    #[test]
    fn an_existing_policy_is_updated_in_place_by_its_controller() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);

        let first = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        store(&mut contract, owner.clone(), &pubkey, "Y2lwaGVy", first, 1, false);
        let before = contract.get_wallet_policy(pubkey.clone()).expect("stored");

        let second = sign_policy(&signing, &pubkey, "bmV3ZXI=", &owner, 2, false);
        store(&mut contract, owner.clone(), &pubkey, "bmV3ZXI=", second, 2, false);
        let after = contract.get_wallet_policy(pubkey.clone()).expect("still there");

        assert_eq!(after.encrypted_data, "bmV3ZXI=", "the new blob must be stored");
        assert_eq!(after.owner, before.owner, "the controller must not change on an update");
        // ONE entry, not two: the owner index is written for new entries only,
        // and a second insert under the same key replaces rather than appends.
        assert_eq!(contract.get_wallet_policies_by_owner(owner).len(), 1);
    }

    /// A stranger cannot take an existing policy over, even holding a valid
    /// signature.
    ///
    /// Two independent rules stand here and this pins the second one: the
    /// signature names its sender (so a lifted one is useless), and the
    /// contract refuses a caller who is not the entry's controller. A test that
    /// only checked the signature would not notice if that rule were dropped —
    /// the owner would then be silently replaceable by anyone who could get a
    /// signature, which is what an agent's own wallet does on request.
    #[test]
    #[should_panic(expected = "Only the original controller")]
    fn a_stranger_with_a_valid_signature_cannot_take_over_an_existing_policy() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let stranger = accounts(3);

        let first = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        store(&mut contract, owner, &pubkey, "Y2lwaGVy", first, 1, false);

        // Signed FOR the stranger, so the signature itself is valid — what
        // stops them is the controller rule.
        let theirs = sign_policy(&signing, &pubkey, "dGhlaXJz", &stranger, 2, false);
        store(&mut contract, stranger, &pubkey, "dGhlaXJz", theirs, 2, false);
    }

    /// A freeze survives a policy edit.
    ///
    /// Freezing takes no wallet signature, because it exists for the case where
    /// the agent's key is compromised and the controller has to act anyway. The
    /// controller's next move is to tighten the policy, and that edit must not
    /// reopen the wallet while the attacker still holds the key.
    /// `unfreeze_wallet` is the way out.
    #[test]
    fn an_edit_does_not_thaw_a_frozen_wallet() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);

        let first = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        store(&mut contract, owner.clone(), &pubkey, "Y2lwaGVy", first, 1, false);

        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        contract.freeze_wallet(pubkey.clone());
        assert!(contract.get_wallet_policy(pubkey.clone()).unwrap().frozen);

        // The controller tightens the policy while the wallet is frozen; the
        // freeze moved the version on, so this write is version 3.
        let second = sign_policy(&signing, &pubkey, "dGlnaHRlcg==", &owner, 3, false);
        store(&mut contract, owner.clone(), &pubkey, "dGlnaHRlcg==", second, 3, false);

        let after = contract.get_wallet_policy(pubkey.clone()).unwrap();
        assert_eq!(after.encrypted_data, "dGlnaHRlcg==", "the edit must land");
        assert!(after.frozen, "the freeze must survive the edit");

        // And thawing is still one explicit call away.
        testing_env!(get_context(owner, NearToken::from_near(0)).build());
        contract.unfreeze_wallet(pubkey.clone());
        assert!(!contract.get_wallet_policy(pubkey).unwrap().frozen);
    }

    /// Freezing and thawing work on the key however it is SPELLED.
    ///
    /// A policy is stored under the canonical key — `store_wallet_policy`
    /// rebuilds it from the parsed bytes, so the hex is lower case. Freeze and
    /// unfreeze looked the entry up by the raw string, so the same
    /// cryptographic key written in upper case answered "Wallet policy not
    /// found": an emergency freeze that fails on capitalisation, and worse, a
    /// wallet that cannot be thawed by a controller who spells it differently
    /// from whatever they stored it with.
    #[test]
    fn a_freeze_and_a_thaw_follow_the_key_not_its_spelling() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let shouted = pubkey.to_uppercase().replace("ED25519:", "ed25519:");
        assert_ne!(shouted, pubkey, "the fixture must actually differ in case");

        let sig = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        store(&mut contract, owner.clone(), &pubkey, "Y2lwaGVy", sig, 1, false);

        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        contract.freeze_wallet(shouted.clone());
        assert!(
            contract.get_wallet_policy(pubkey.clone()).unwrap().frozen,
            "the shouted key names the same wallet"
        );

        testing_env!(get_context(owner, NearToken::from_near(0)).build());
        contract.unfreeze_wallet(shouted);
        assert!(!contract.get_wallet_policy(pubkey).unwrap().frozen);
    }

    /// A FIRST policy is not frozen. There is nothing to carry, and starting
    /// frozen would make every new wallet dead on arrival.
    #[test]
    fn a_new_policy_starts_unfrozen() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);

        let sig = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        store(&mut contract, owner, &pubkey, "Y2lwaGVy", sig, 1, false);

        assert!(!contract.get_wallet_policy(pubkey).unwrap().frozen);
    }

    /// The data is length-prefixed, so a policy blob may contain colons — and
    /// two different blobs can never produce one message.
    #[test]
    fn the_length_prefix_keeps_two_blobs_apart() {
        let caller: AccountId = "alice.near".parse().unwrap();
        let a = crate::wallet::policy_store_message("ed25519:ab", 1, false, false, 1_700_000_000, "x:y", &caller);
        let b = crate::wallet::policy_store_message("ed25519:ab", 1, false, false, 1_700_000_000, "x", &caller);
        assert_ne!(a, b);
        assert!(a.contains(":3:x:y:"), "{a}");
        assert!(b.contains(":1:x:"), "{b}");
    }

    // ----- version and lock -----

    /// A first policy is version 1 and nothing else: 0 is not a version a write
    /// can store, and 2 would skip one.
    #[test]
    #[should_panic(expected = "policy version is 0, this signature was made for 2")]
    fn a_first_policy_cannot_claim_version_two() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        write(&mut contract, &signing, &pubkey, "Y2lwaGVy", &accounts(2), 2, false);
    }

    #[test]
    #[should_panic(expected = "policy version is 0, this signature was made for 0")]
    fn a_first_policy_cannot_claim_version_zero() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        write(&mut contract, &signing, &pubkey, "Y2lwaGVy", &accounts(2), 0, false);
    }

    /// The version is checked before the signature, in words that say what
    /// happened: the policy moved on, sign again.
    #[test]
    #[should_panic(expected = "policy version is 1, this signature was made for 1")]
    fn a_signature_is_good_for_one_write() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let sig = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        store(&mut contract, owner.clone(), &pubkey, "Y2lwaGVy", sig.clone(), 1, false);
        // The same (blob, signature) pair, filed again by the same account.
        store(&mut contract, owner, &pubkey, "Y2lwaGVy", sig, 1, false);
    }

    /// The version is SIGNED: a signature made for version 1 presented with
    /// the right version argument is still not a signature over this write.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_stale_signature_cannot_be_relabelled_with_the_right_version() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        write(&mut contract, &signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        let stale = sign_policy(&signing, &pubkey, "bmV3ZXI=", &owner, 1, false);
        store(&mut contract, owner, &pubkey, "bmV3ZXI=", stale, 2, false);
    }

    /// The lock is SIGNED: the contract learns it from the argument, and the
    /// argument must be what the keystore signed.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn the_lock_argument_must_match_the_signed_lock() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let unlocked = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        store(&mut contract, owner, &pubkey, "Y2lwaGVy", unlocked, 1, true);
    }

    /// The old message format is gone: a `v1` signature verifies nothing.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn a_v1_signature_is_refused() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let v1 = format!("store_wallet_policy:v1:{}:{}:{}:{}", pubkey, "Y2lwaGVy".len(), "Y2lwaGVy", owner);
        let _ = VALID_UNTIL;
        let hash: [u8; 32] = Sha256::digest(v1.as_bytes()).into();
        let sig = hex::encode(signing.sign(&hash).to_bytes());
        store(&mut contract, owner, &pubkey, "Y2lwaGVy", sig, 1, false);
    }

    /// Each write stores its version and its lock, and the views show both.
    #[test]
    fn a_write_stores_its_version_and_lock() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);

        write(&mut contract, &signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        let v = contract.get_wallet_policy(pubkey.clone()).unwrap();
        assert_eq!((v.version, v.locked), (1, false));

        write(&mut contract, &signing, &pubkey, "bG9ja2Vk", &owner, 2, true);
        let v = contract.get_wallet_policy(pubkey.clone()).unwrap();
        assert_eq!((v.version, v.locked), (2, true));
        assert_eq!(v.encrypted_data, "bG9ja2Vk");
        let listed = contract.get_wallet_policies_by_owner(owner.clone());
        assert_eq!(listed.len(), 1);
        assert_eq!((listed[0].version, listed[0].locked), (2, true));

        // Unlocking is a write like any other: the keystore signed it with the
        // quorum, the contract stores what was signed.
        write(&mut contract, &signing, &pubkey, "b3Blbg==", &owner, 3, false);
        let v = contract.get_wallet_policy(pubkey).unwrap();
        assert_eq!((v.version, v.locked), (3, false));
    }

    /// A locked policy is not deleted: that would be the one write past the
    /// approvers.
    #[test]
    #[should_panic(expected = "policy is locked: store an unlocked policy with the approvers' quorum first")]
    fn a_locked_policy_cannot_be_deleted() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        write(&mut contract, &signing, &pubkey, "bG9ja2Vk", &owner, 1, true);
        testing_env!(get_context(owner, NearToken::from_near(0)).build());
        contract.delete_wallet_policy(pubkey);
    }

    /// Unlock under the quorum, then delete; the version record stays, so a
    /// policy created again under the key continues the versions and a
    /// signature made before the delete does not store.
    #[test]
    fn a_deleted_policy_keeps_its_version() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        write(&mut contract, &signing, &pubkey, "bG9ja2Vk", &owner, 1, true);
        write(&mut contract, &signing, &pubkey, "b3Blbg==", &owner, 2, false);

        // Signed before the delete: for an old version, and for the next one.
        let old = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        let next = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 3, false);

        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        contract.delete_wallet_policy(pubkey.clone());
        assert!(contract.get_wallet_policy(pubkey.clone()).is_none());
        assert_eq!(contract.get_wallet_policy_version(pubkey.clone()), 3, "the delete moves the version on");

        for (sig, version) in [(old, 1), (next, 3)] {
            testing_env!(get_context(owner.clone(), NearToken::from_near(1)).build());
            let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                contract.store_wallet_policy(pubkey.clone(), "Y2lwaGVy".to_string(), sig, version, false, VALID_UNTIL, None, None);
            }));
            let why = refusal(refused, "a signature made before the delete must not store");
            assert!(why.contains(&format!("policy version is 3, this signature was made for {version}")), "{why}");
        }

        write(&mut contract, &signing, &pubkey, "Y2lwaGVy", &owner, 4, false);
        let view = contract.get_wallet_policy(pubkey).unwrap();
        assert_eq!((view.version, view.locked), (4, false));
    }

    /// The version record is paid with the first write and kept back on a
    /// delete; a policy stored again under the key does not pay for it twice.
    #[test]
    fn the_version_record_is_paid_once_and_kept() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let first = contract.estimate_wallet_policy_cost(pubkey.clone(), "Y2lwaGVy".to_string(), None).0;
        write(&mut contract, &signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        let held = contract.get_wallet_policy(pubkey.clone()).unwrap().storage_deposit.0;
        // The version record: the record overhead, the map's one-byte prefix
        // and the wallet key, a u64 and a bool.
        let record = (40 + 1 + 4 + pubkey.len() as u128 + 8 + 1) * crate::STORAGE_PRICE_PER_BYTE;
        assert_eq!(first - held, record);

        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        contract.delete_wallet_policy(pubkey.clone());
        let refunded: u128 = near_sdk::test_utils::get_created_receipts()
            .into_iter()
            .flat_map(|r| r.actions)
            .filter_map(|a| match a {
                near_sdk::mock::MockAction::Transfer { deposit, .. } => Some(deposit.as_yoctonear()),
                _ => None,
            })
            .sum();
        assert_eq!(refunded, held, "the delete refunds the policy, not the version record");

        let again = contract.estimate_wallet_policy_cost(pubkey, "Y2lwaGVy".to_string(), None).0;
        assert_eq!(again, held);
    }

    /// Under a lock the controller freezes alone and does not unfreeze alone:
    /// a write keeps the freeze unless the keystore signed it with `unfreeze`,
    /// which under a lock it does only with the quorum; the lock stays.
    #[test]
    fn under_a_lock_the_freeze_is_lifted_by_a_write_signed_with_unfreeze() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        write(&mut contract, &signing, &pubkey, "bG9ja2Vk", &owner, 1, true);

        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        contract.freeze_wallet(pubkey.clone());
        let v = contract.get_wallet_policy(pubkey.clone()).unwrap();
        assert!(v.frozen && v.locked);

        // A write signed without unfreeze keeps the freeze (the freeze made it version 3).
        write(&mut contract, &signing, &pubkey, "dGlnaHRlcg==", &owner, 3, true);
        let v = contract.get_wallet_policy(pubkey.clone()).unwrap();
        assert!(v.frozen && v.locked && v.version == 3);

        // The controller alone: refused while locked.
        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        let thaw = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| contract.unfreeze_wallet(pubkey.clone())));
        let why = refusal(thaw, "a locked wallet is not unfrozen by its controller alone");
        assert!(why.contains("policy is locked: the freeze is lifted by a policy write"), "{why}");
        assert!(contract.get_wallet_policy(pubkey.clone()).unwrap().frozen);

        // The unfreeze is inside the signature: claimed without it, the write is refused.
        let plain = sign_policy(&signing, &pubkey, "dGhhdw==", &owner, 4, true);
        testing_env!(get_context(owner.clone(), NearToken::from_near(1)).build());
        let forged = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.store_wallet_policy(pubkey.clone(), "dGhhdw==".into(), plain.clone(), 4, true, VALID_UNTIL, None, Some(true))
        }));
        let why = refusal(forged, "an unfreeze the signature does not carry is refused");
        assert!(why.contains("Invalid Ed25519 wallet signature"), "{why}");
        assert!(contract.get_wallet_policy(pubkey.clone()).unwrap().frozen);

        // Signed with unfreeze: the freeze is lifted, the lock stays.
        let thaw = sign_policy_unfreezing(&signing, &pubkey, "dGhhdw==", &owner, 4, true, true);
        testing_env!(get_context(owner.clone(), NearToken::from_near(1)).build());
        contract.store_wallet_policy(pubkey.clone(), "dGhhdw==".into(), thaw, 4, true, VALID_UNTIL, None, Some(true));
        let v = contract.get_wallet_policy(pubkey).unwrap();
        assert!(!v.frozen && v.locked && v.version == 4);
    }

    /// A freeze moves the version on: a write signed before it, `unfreeze`
    /// included, cannot be filed after it.
    #[test]
    fn a_freeze_voids_every_policy_signature_made_before_it() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        write(&mut contract, &signing, &pubkey, "bG9ja2Vk", &owner, 1, true);

        // Signed for version 2, with unfreeze, while nothing was frozen.
        let early = sign_policy_unfreezing(&signing, &pubkey, "ZWFybHk=", &owner, 2, true, true);
        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        contract.freeze_wallet(pubkey.clone());
        let v = contract.get_wallet_policy(pubkey.clone()).unwrap();
        assert!(v.frozen && v.locked && v.version == 2, "the freeze moved the version on");

        testing_env!(get_context(owner.clone(), NearToken::from_near(1)).build());
        let filed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.store_wallet_policy(pubkey.clone(), "ZWFybHk=".into(), early.clone(), 2, true, VALID_UNTIL, None, Some(true))
        }));
        let why = refusal(filed, "a signature from before the freeze is refused");
        assert!(why.contains("policy version is 2, this signature was made for 2"), "{why}");
        assert!(contract.get_wallet_policy(pubkey.clone()).unwrap().frozen);

        // A freeze of the frozen wallet voids an unfreeze signed since.
        let released = sign_policy_unfreezing(&signing, &pubkey, "cmVsZWFzZWQ=", &owner, 3, true, true);
        testing_env!(get_context(owner.clone(), NearToken::from_near(0)).build());
        contract.freeze_wallet(pubkey.clone());
        let v = contract.get_wallet_policy(pubkey.clone()).unwrap();
        assert!(v.frozen && v.version == 3, "a freeze again moves the version on");
        testing_env!(get_context(owner.clone(), NearToken::from_near(1)).build());
        let filed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.store_wallet_policy(pubkey.clone(), "cmVsZWFzZWQ=".into(), released.clone(), 3, true, VALID_UNTIL, None, Some(true))
        }));
        let why = refusal(filed, "an unfreeze signed before the second freeze is refused");
        assert!(why.contains("policy version is 3, this signature was made for 3"), "{why}");

        // One made after the last freeze, for the version after it, lifts it.
        let after = sign_policy_unfreezing(&signing, &pubkey, "YWZ0ZXI=", &owner, 4, true, true);
        testing_env!(get_context(owner, NearToken::from_near(1)).build());
        contract.store_wallet_policy(pubkey.clone(), "YWZ0ZXI=".into(), after, 4, true, VALID_UNTIL, None, Some(true));
        let v = contract.get_wallet_policy(pubkey).unwrap();
        assert!(!v.frozen && v.locked && v.version == 4);
    }

    /// The refusal says what to do.
    #[test]
    #[should_panic(expected = "policy is locked: the freeze is lifted by a policy write the approvers' quorum signs with unfreeze")]
    fn a_locked_wallet_is_not_unfrozen_by_its_controller() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        write(&mut contract, &signing, &pubkey, "bG9ja2Vk", &owner, 1, true);
        testing_env!(get_context(owner, NearToken::from_near(0)).build());
        contract.freeze_wallet(pubkey.clone());
        contract.unfreeze_wallet(pubkey);
    }

    /// The estimate is the charge, version record included: attaching exactly
    /// it stores, one yocto less does not. The record is not held as refundable.
    #[test]
    fn the_estimate_covers_the_version_record() {
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let cost = setup_contract()
            .estimate_wallet_policy_cost(pubkey.clone(), "Y2lwaGVy".to_string(), None)
            .0;

        let mut exact = setup_contract();
        let sig = sign_policy(&signing, &pubkey, "Y2lwaGVy", &owner, 1, false);
        testing_env!(get_context(owner.clone(), NearToken::from_yoctonear(cost)).build());
        exact.store_wallet_policy(pubkey.clone(), "Y2lwaGVy".to_string(), sig.clone(), 1, false, VALID_UNTIL, None, None);
        // The version record: the record overhead, the map's one-byte prefix
        // and the wallet key, a u64 and a bool.
        let record = (40 + 1 + 4 + pubkey.len() as u128 + 8 + 1) * crate::STORAGE_PRICE_PER_BYTE;
        assert_eq!(exact.get_wallet_policy(pubkey.clone()).unwrap().storage_deposit.0, cost - record);

        let mut short = setup_contract();
        testing_env!(get_context(owner, NearToken::from_yoctonear(cost - 1)).build());
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            short.store_wallet_policy(pubkey.clone(), "Y2lwaGVy".to_string(), sig, 1, false, VALID_UNTIL, None, None);
        }));
        assert!(refused.is_err(), "one yocto short of the estimate must be refused");
    }

    // ----- the deadline -----

    fn sign_until(signing: &SigningKey, pubkey: &str, data: &str, caller: &AccountId, valid_until: u64) -> String {
        let message = crate::wallet::policy_store_message(pubkey, 1, false, false, valid_until, data, caller);
        let hash: [u8; 32] = Sha256::digest(message.as_bytes()).into();
        hex::encode(signing.sign(&hash).to_bytes())
    }

    /// A signature is filable up to and including its deadline, and told so
    /// after it — before the cryptographic check.
    #[test]
    fn a_signature_is_filable_until_its_deadline_and_not_after() {
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let until = 1_700_000_000u64;
        let sig = sign_until(&signing, &pubkey, "Y2lwaGVy", &owner, until);

        // One second late, on an empty chain: refused for the deadline, in
        // words, before the signature is looked at.
        let mut contract = setup_contract();
        let mut ctx = get_context(owner.clone(), NearToken::from_near(1));
        ctx.block_timestamp((until + 1) * 1_000_000_000);
        testing_env!(ctx.build());
        let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            contract.store_wallet_policy(pubkey.clone(), "Y2lwaGVy".to_string(), sig.clone(), 1, false, until, None, None);
        }));
        let msg = refused.expect_err("one second late must be refused");
        let msg = msg.downcast_ref::<String>().cloned().unwrap_or_default();
        assert!(msg.contains("this policy signature expired at 1700000000"), "{msg}");
        assert!(contract.get_wallet_policy(pubkey.clone()).is_none(), "nothing was stored");

        // At the deadline itself: filed.
        let mut ctx = get_context(owner.clone(), NearToken::from_near(1));
        ctx.block_timestamp(until * 1_000_000_000);
        testing_env!(ctx.build());
        contract.store_wallet_policy(pubkey.clone(), "Y2lwaGVy".to_string(), sig, 1, false, until, None, None);
        assert_eq!(contract.get_wallet_policy(pubkey).unwrap().version, 1);
    }

    /// The deadline is SIGNED: moving it with the argument is a bad signature.
    #[test]
    #[should_panic(expected = "Invalid Ed25519 wallet signature")]
    fn the_deadline_argument_must_match_the_signed_deadline() {
        let mut contract = setup_contract();
        let (signing, pubkey) = wallet();
        let owner = accounts(2);
        let sig = sign_until(&signing, &pubkey, "Y2lwaGVy", &owner, 1_700_000_000);
        testing_env!(get_context(owner, NearToken::from_near(1)).build());
        contract.store_wallet_policy(pubkey, "Y2lwaGVy".to_string(), sig, 1, false, VALID_UNTIL, None, None);
    }
}


mod project_transfer_event_tests {
    use crate::*;
    use near_sdk::test_utils::{accounts, get_logs, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    fn ctx(predecessor: AccountId, deposit: NearToken) -> VMContextBuilder {
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(predecessor).attached_deposit(deposit);
        b
    }

    /// The `system_event` payloads logged by the last call, parsed.
    fn system_events() -> Vec<serde_json::Value> {
        get_logs()
            .iter()
            .filter_map(|l| l.strip_prefix("EVENT_JSON:"))
            .map(|j| serde_json::from_str::<serde_json::Value>(j).expect("event is JSON"))
            .filter(|e| e["event"] == "system_event")
            .collect()
    }

    /// A transfer tells the workers both names and the uuid that moved, under
    /// the contract's own standard and version, so the coordinator can drop
    /// every cached name → uuid entry the move made wrong.
    #[test]
    fn a_transfer_emits_project_transferred_with_both_names() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);

        testing_env!(ctx(accounts(1), NearToken::from_near(10)).build());
        c.create_project(
            "app".to_string(),
            CodeSource::WasmUrl {
                url: "https://example.invalid/app.wasm".to_string(),
                hash: "ab".repeat(32),
                build_target: None,
            },
        );
        let uuid = c.get_project(format!("{}/app", accounts(1))).unwrap().uuid;

        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());

        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));

        let events = system_events();
        assert_eq!(events.len(), 1, "exactly one system event: {events:?}");
        let event = &events[0];
        assert_eq!(event["standard"], c.event_standard.as_str());
        assert_eq!(event["version"], c.event_version.as_str());

        let data = event["data"].as_array().expect("data is an array");
        assert_eq!(data.len(), 1);
        let t = &data[0]["ProjectTransferred"];
        assert_eq!(t["old_project_id"], format!("{}/app", accounts(1)));
        assert_eq!(t["new_project_id"], format!("{}/app", accounts(2)));
        assert_eq!(t["project_uuid"], uuid.as_str());
        assert_eq!(t["old_owner"], accounts(1).as_str());
        assert_eq!(t["new_owner"], accounts(2).as_str());
        assert_eq!(
            t.as_object().unwrap().len(),
            5,
            "the event carries exactly the five fields: {t}"
        );

        // The uuid moved with the project; the old name is free.
        assert_eq!(c.get_project(format!("{}/app", accounts(2))).unwrap().uuid, uuid);
        assert!(c.get_project(format!("{}/app", accounts(1))).is_none());
    }

    /// Deleting a project still announces the cleanup under its name and uuid:
    /// the coordinator drops the cached name → uuid entry from that event.
    #[test]
    fn a_delete_emits_project_storage_cleanup_with_name_and_uuid() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);

        testing_env!(ctx(accounts(1), NearToken::from_near(10)).build());
        c.create_project(
            "app".to_string(),
            CodeSource::WasmUrl {
                url: "https://example.invalid/app.wasm".to_string(),
                hash: "ab".repeat(32),
                build_target: None,
            },
        );
        let uuid = c.get_project(format!("{}/app", accounts(1))).unwrap().uuid;

        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.delete_project("app".to_string());

        let events = system_events();
        let cleanup = events
            .iter()
            .find_map(|e| e["data"][0].get("ProjectStorageCleanup").cloned())
            .expect("a delete announces the cleanup");
        assert_eq!(cleanup["project_id"], format!("{}/app", accounts(1)));
        assert_eq!(cleanup["project_uuid"], uuid.as_str());
    }
}

/// A project moves only onto an acceptance the receiving account gave for
/// exactly that project and that owner; names are ASCII; a priced project
/// stays where its price is.
mod project_transfer_acceptance_tests {
    use crate::*;
    use near_sdk::mock::MockAction;
    use near_sdk::test_utils::{accounts, get_created_receipts, get_logs, VMContextBuilder};
    use near_sdk::{testing_env, NearToken};

    const PRICE: u128 = crate::STORAGE_PRICE_PER_BYTE;

    fn ctx(predecessor: AccountId, deposit: NearToken) -> VMContextBuilder {
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(predecessor).attached_deposit(deposit);
        b
    }

    fn source() -> CodeSource {
        CodeSource::WasmUrl {
            url: "https://example.invalid/app.wasm".to_string(),
            hash: "ab".repeat(32),
            build_target: None,
        }
    }

    /// A contract with `accounts(1)/app` on it.
    fn with_app() -> Contract {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        testing_env!(ctx(accounts(1), NearToken::from_near(10)).build());
        c.create_project("app".to_string(), source());
        c
    }

    fn transfers() -> Vec<(AccountId, u128)> {
        get_created_receipts()
            .into_iter()
            .flat_map(|r| {
                let to = r.receiver_id.clone();
                r.actions.into_iter().filter_map(move |a| match a {
                    MockAction::Transfer { deposit, .. } => Some((to.clone(), deposit.as_yoctonear())),
                    _ => None,
                })
            })
            .collect()
    }

    fn system_event(name: &str) -> Option<serde_json::Value> {
        get_logs()
            .iter()
            .filter_map(|l| l.strip_prefix("EVENT_JSON:"))
            .map(|j| serde_json::from_str::<serde_json::Value>(j).expect("event is JSON"))
            .filter(|e| e["event"] == "system_event")
            .find_map(|e| e["data"][0].get(name).cloned())
    }

    #[test]
    #[should_panic(expected = "has not accepted project")]
    fn a_transfer_without_an_acceptance_is_refused() {
        let mut c = with_app();
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));
    }

    /// Accept, transfer: the project moves, the acceptance is consumed and
    /// its deposit goes back to the acceptor in the transfer's receipts.
    #[test]
    fn an_accepted_project_moves_and_the_acceptance_is_consumed() {
        let mut c = with_app();
        let uuid = c.get_project(format!("{}/app", accounts(1))).unwrap().uuid;

        let quoted = c.estimate_transfer_acceptance_cost(accounts(2), accounts(1), "app".to_string()).0;
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        let refunds = transfers();
        assert_eq!(refunds.len(), 1, "the excess over the record comes back: {refunds:?}");
        let (to, excess) = &refunds[0];
        assert_eq!(*to, accounts(2));
        let charged = NearToken::from_near(1).as_yoctonear() - excess;
        assert!(charged > 0, "the record costs something");
        assert!(
            quoted >= charged && quoted - charged <= 8 * PRICE,
            "the estimate is at least the charge and within a few bytes of it: quoted {quoted}, charged {charged}"
        );
        let accepted = system_event("ProjectTransferAccepted").expect("the acceptance is announced");
        assert_eq!(accepted["new_owner"], accounts(2).as_str());
        assert_eq!(accepted["from"], accounts(1).as_str());
        assert_eq!(accepted["name"], "app");

        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));
        assert_eq!(c.get_project(format!("{}/app", accounts(2))).unwrap().uuid, uuid);
        assert!(c.get_project(format!("{}/app", accounts(1))).is_none());
        assert_eq!(
            transfers(),
            vec![(accounts(2), charged)],
            "the record's deposit returns to the acceptor when the record is consumed"
        );
        assert_eq!(
            c.list_user_projects(accounts(2)).len(), 1);
        assert!(c.list_user_projects(accounts(1)).is_empty());

        // Consumed: the same owner re-creating the name cannot move it again
        // on the old acceptance.
        testing_env!(ctx(accounts(1), NearToken::from_near(10)).build());
        c.create_project("app".to_string(), source());
        testing_env!(ctx(accounts(2), NearToken::from_near(0)).build());
        // accounts(2) still owns its `app`, so it could not even accept again —
        // and the transfer finds no record.
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        let again = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.transfer_project("app".to_string(), accounts(2));
        }));
        assert!(again.is_err(), "an acceptance is used once");
    }

    /// An acceptance is for one owner: a project of the same name from
    /// somebody else does not move onto it.
    #[test]
    #[should_panic(expected = "has not accepted project")]
    fn an_acceptance_names_the_owner_it_is_from() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(3), "app".to_string());
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));
    }

    #[test]
    fn a_revoked_acceptance_refunds_and_no_longer_admits() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        let excess = transfers()[0].1;
        let charged = NearToken::from_near(1).as_yoctonear() - excess;

        testing_env!(ctx(accounts(2), NearToken::from_near(0)).build());
        c.revoke_project_transfer(accounts(1), "app".to_string());
        assert_eq!(transfers(), vec![(accounts(2), charged)]);
        let revoked = system_event("ProjectTransferRevoked").expect("the revocation is announced");
        assert_eq!(revoked["new_owner"], accounts(2).as_str());

        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        let moved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.transfer_project("app".to_string(), accounts(2));
        }));
        assert!(moved.is_err(), "a revoked acceptance admits nothing");
    }

    #[test]
    #[should_panic(expected = "has no acceptance for project")]
    fn only_an_existing_acceptance_can_be_revoked() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_near(0)).build());
        c.revoke_project_transfer(accounts(1), "app".to_string());
    }

    #[test]
    #[should_panic(expected = "Insufficient storage deposit for the acceptance record")]
    fn an_acceptance_needs_its_deposit() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_yoctonear(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
    }

    #[test]
    #[should_panic(expected = "has already accepted project")]
    fn an_acceptance_is_given_once() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
    }

    /// The acceptor already has a project of that name: the transfer would
    /// be refused, so the acceptance is refused first.
    #[test]
    #[should_panic(expected = "already exists; a transfer onto that name would be refused")]
    fn an_acceptance_for_a_name_the_acceptor_holds_is_refused() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_near(10)).build());
        c.create_project("app".to_string(), source());
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
    }

    /// The acceptance may precede the project: a standing agreement.
    #[test]
    fn an_acceptance_may_be_given_before_the_project_exists() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        testing_env!(ctx(accounts(1), NearToken::from_near(10)).build());
        c.create_project("app".to_string(), source());
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));
        assert!(c.get_project(format!("{}/app", accounts(2))).is_some());
    }

    /// Moving a project to oneself still needs the acceptance: one rule, no
    /// special case to reason about.
    #[test]
    #[should_panic(expected = "has not accepted project")]
    fn a_transfer_to_oneself_needs_an_acceptance_too() {
        let mut c = with_app();
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(1));
    }

    /// The estimate is the chain's own figure, so it equals the charge at
    /// every length — checked at the longest key there is: two 64-character
    /// accounts and a 64-byte name.
    #[test]
    fn the_estimate_equals_the_charge_at_the_longest_key() {
        let long_owner: AccountId = format!("{}.near", "o".repeat(59)).parse().unwrap();
        let long_taker: AccountId = format!("{}.near", "t".repeat(59)).parse().unwrap();
        let long_name = "n".repeat(64);
        assert_eq!(long_owner.as_str().len(), 64);

        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        let quoted = c
            .estimate_transfer_acceptance_cost(long_taker.clone(), long_owner.clone(), long_name.clone())
            .0;

        testing_env!(ctx(long_taker.clone(), NearToken::from_near(1)).build());
        c.accept_project_transfer(long_owner.clone(), long_name.clone());
        let excess = transfers()[0].1;
        let charged = NearToken::from_near(1).as_yoctonear() - excess;
        assert_eq!(quoted, charged, "quoted {quoted}, charged {charged}");
        assert_eq!(
            c.get_project_transfer_acceptance(long_taker, long_owner, long_name),
            Some(U128(charged)),
            "the view answers the deposit held"
        );
    }

    /// The acceptor takes the name themselves after accepting: the transfer
    /// is refused. On chain the panic reverts the receipt, so nothing moves
    /// and the acceptance stays (revocable); the mock VM does not roll back,
    /// so that half is the chain's to keep and `project_transfer_e2e.sh`'s to
    /// check.
    #[test]
    #[should_panic(expected = "already exists")]
    fn a_name_the_acceptor_took_meanwhile_refuses_the_transfer() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        testing_env!(ctx(accounts(2), NearToken::from_near(10)).build());
        c.create_project("app".to_string(), source());

        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));
    }

    #[test]
    #[should_panic(expected = "Project not found")]
    fn an_acceptance_for_a_project_that_does_not_exist_moves_nothing() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));
    }

    /// An owner may accept their own not-yet-created name and transfer the
    /// project to themselves: one rule, and the round trip is a no-op.
    #[test]
    fn a_self_transfer_on_a_self_acceptance_round_trips() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        testing_env!(ctx(accounts(1), NearToken::from_near(10)).build());
        c.create_project("app".to_string(), source());
        let uuid = c.get_project(format!("{}/app", accounts(1))).unwrap().uuid;
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(1));
        assert_eq!(c.get_project(format!("{}/app", accounts(1))).unwrap().uuid, uuid);
        assert_eq!(c.list_user_projects(accounts(1)).len(), 1);
        assert!(c.get_project_transfer_acceptance(accounts(1), accounts(1), "app".to_string()).is_none());
    }

    /// A pause stops new acceptances, not the way out of one: the deposit
    /// comes back while paused, as a project can be deleted while paused.
    #[test]
    fn a_pause_does_not_hold_an_acceptor_s_deposit() {
        let mut c = with_app();
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        c.set_paused(true);

        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        let accepted = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            c.accept_project_transfer(accounts(1), "other".to_string());
        }));
        assert!(accepted.is_err(), "no new acceptance while paused");

        testing_env!(ctx(accounts(2), NearToken::from_near(0)).build());
        c.revoke_project_transfer(accounts(1), "app".to_string());
        assert_eq!(transfers().len(), 1, "the deposit comes back while paused");
    }

    #[test]
    #[should_panic(expected = "a priced project does not move")]
    fn a_priced_project_does_not_move() {
        let mut c = with_app();
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        c.set_project_pricing(
            format!("{}/app", accounts(1)),
            crate::payment::ProjectPricing {
                author_account_id: accounts(3),
                operations: vec![crate::payment::OperationPrice {
                    operation: "send".to_string(),
                    price_usd: U128(10_000),
                    developer_share_bp: 5_000,
                }],
            },
        );
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "app".to_string());
        testing_env!(ctx(accounts(1), NearToken::from_near(0)).build());
        c.transfer_project("app".to_string(), accounts(2));
    }

    /// `polymаrket` with a Cyrillic а is not a project name.
    #[test]
    #[should_panic(expected = "ASCII letters, digits, dash, or underscore")]
    fn a_project_name_is_ascii() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        testing_env!(ctx(accounts(1), NearToken::from_near(10)).build());
        c.create_project("polym\u{430}rket".to_string(), source());
    }

    #[test]
    #[should_panic(expected = "ASCII letters, digits, dash, or underscore")]
    fn an_acceptance_holds_names_to_the_same_rule() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);
        testing_env!(ctx(accounts(2), NearToken::from_near(1)).build());
        c.accept_project_transfer(accounts(1), "polym\u{430}rket".to_string());
    }
}

/// Every field of a code source becomes part of a version key or reaches the
/// worker, and the contract logs version keys: none may carry an event, a line
/// break or anything the worker could not use.
#[cfg(test)]
mod code_source_tests {
    use super::*;
    use crate::projects::code_source_error;
    use near_sdk::test_utils::get_logs;

    const HASH: &str = "cbf80ed0080dd62f2041745cdc958ec0fbd192f33aeaa756f7873d742204b2f8";
    const FORGED: &str = r#"EVENT_JSON:{"standard":"near-outlayer","version":"1.0.0","event":"system_event","data":[{"ProjectStorageCleanup":{"project_id":"v.near/a","project_uuid":"p0000000000000001","timestamp":1}}]}"#;

    fn wasm(url: &str, hash: &str) -> CodeSource {
        CodeSource::WasmUrl { url: url.to_string(), hash: hash.to_string(), build_target: None }
    }

    fn github(repo: &str, commit: &str) -> CodeSource {
        CodeSource::GitHub { repo: repo.to_string(), commit: commit.to_string(), build_target: None }
    }

    fn owner_context() {
        testing_env!(get_context(accounts(2), NearToken::from_near(1)).build());
    }

    #[test]
    fn a_wasm_url_source_needs_a_64_lowercase_hex_hash() {
        let url = "https://wasmhub.testnet.fastfs.io/fastfs.testnet/app.wasm";
        assert_eq!(code_source_error(&wasm(url, HASH)), None);
        for bad in [
            "",
            "ab",
            &HASH[..63],
            &format!("{HASH}0"),
            &HASH.to_uppercase(),
            &format!("{}g", &HASH[..63]),
            FORGED,
            &format!("{}\n", &HASH[..63]),
            &format!("{HASH}\n{FORGED}"),
        ] {
            assert!(code_source_error(&wasm(url, bad)).is_some(), "accepted hash {bad:?}");
        }
    }

    #[test]
    fn a_wasm_url_source_needs_a_clean_https_url() {
        assert_eq!(code_source_error(&wasm("https://example.invalid/app.wasm", HASH)), None);
        for bad in [
            "http://example.invalid/app.wasm",
            "ipfs://bafy",
            "https://",
            "https://example.invalid/a b.wasm",
            "https://example.invalid/a.wasm\nEVENT_JSON:{}",
            "https://example.invalid/a.wasm\t",
            "https://example.invalid/EVENT_JSON",
        ] {
            assert!(code_source_error(&wasm(bad, HASH)).is_some(), "accepted url {bad:?}");
        }
        let long = format!("https://example.invalid/{}", "a".repeat(2048));
        assert!(code_source_error(&wasm(&long, HASH)).is_some());
    }

    /// The forms the docs, CLI and tests use all pass.
    #[test]
    fn github_sources_in_use_pass() {
        for (repo, commit) in [
            ("https://github.com/out-layer/random-example", "main"),
            ("https://github.com/test/repo", "abc123"),
            ("github.com/alice/project", "stable-v1.0"),
            ("out-layer/eas-attestor", "0"),
            ("github.com/a/b", "a1b2c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8a9b0"),
            ("https://github.com/owner/repo.git", "release/2024-01"),
            ("github.com/owner/my_repo", "v1.2.3+build"),
        ] {
            assert_eq!(code_source_error(&github(repo, commit)), None, "{repo}@{commit}");
        }
    }

    #[test]
    fn github_sources_that_could_carry_an_event_or_an_option_are_refused() {
        for (repo, commit) in [
            ("", "main"),
            ("github.com/a/b", ""),
            ("github.com/a b", "main"),
            ("github.com/a/b\nEVENT_JSON:{}", "main"),
            ("github.com/a/b", "main\nx"),
            ("github.com/a/b", FORGED),
            ("github.com/EVENT_JSON/b", "main"),
            ("github.com/a/b", "EVENT_JSON"),
            ("github.com/a/{b}", "main"),
            ("github.com/a/\"b\"", "main"),
            ("--upload-pack=x", "main"),
            ("github.com/a/b", "--upload-pack=x"),
            ("github.com/a/b", "-x"),
            ("github.com/../b", "main"),
            ("github.com/a/b", "a..b"),
            ("git@github.com:a/b", "main"),
        ] {
            assert!(code_source_error(&github(repo, commit)).is_some(), "accepted {repo:?}@{commit:?}");
        }
        assert!(code_source_error(&github(&"a".repeat(513), "main")).is_some());
        assert!(code_source_error(&github("a/b", &"a".repeat(257))).is_some());
    }

    #[test]
    fn a_build_target_is_a_plain_word() {
        let with = |t: &str| CodeSource::GitHub {
            repo: "a/b".to_string(),
            commit: "main".to_string(),
            build_target: Some(t.to_string()),
        };
        assert_eq!(code_source_error(&with("wasm32-wasip2")), None);
        assert_eq!(code_source_error(&with("wasm32-wasi")), None);
        assert!(code_source_error(&with("")).is_some());
        assert!(code_source_error(&with("wasm32 wasip2")).is_some());
        assert!(code_source_error(&with("x\nEVENT_JSON:{}")).is_some());
    }

    #[test]
    #[should_panic(expected = "source.hash must be the SHA-256 of the WASM")]
    fn create_project_refuses_an_event_as_its_hash() {
        let mut c = setup_contract();
        owner_context();
        c.create_project("app".to_string(), wasm("https://example.invalid/a.wasm", FORGED));
    }

    #[test]
    #[should_panic(expected = "source.commit must be a commit hash")]
    fn add_version_refuses_a_line_break_in_the_commit() {
        let mut c = setup_contract();
        owner_context();
        c.create_project("app".to_string(), github("github.com/a/b", "main"));
        c.add_version("app".to_string(), github("github.com/a/b", &format!("x\n{FORGED}")), true);
    }

    #[test]
    #[should_panic(expected = "source.hash must be the SHA-256 of the WASM")]
    fn request_execution_refuses_an_inline_source_with_a_bad_hash() {
        let mut c = setup_contract();
        owner_context();
        c.request_execution(
            ExecutionSource::WasmUrl {
                url: "https://example.invalid/a.wasm".to_string(),
                hash: "EVENT_JSON:{}".to_string(),
                build_target: None,
            },
            None,
            None,
            None,
            None,
            None,
            None,
        );
    }

    /// A well-formed source is stored, and no log of the contract starts with
    /// anything the caller wrote.
    #[test]
    fn a_valid_project_is_created_and_its_logs_start_with_the_contracts_words() {
        let mut c = setup_contract();
        owner_context();
        c.create_project("app".to_string(), wasm("https://example.invalid/a.wasm", HASH));
        c.add_version("app".to_string(), github("github.com/a/b", "main"), false);
        c.set_active_version("app".to_string(), "github.com/a/b@main".to_string());
        let project_id = format!("{}/app", accounts(2));
        assert_eq!(c.get_project(project_id).unwrap().active_version, "github.com/a/b@main");
        let logs = get_logs();
        assert!(!logs.is_empty());
        for log in logs {
            assert!(
                log.starts_with("Project created: ")
                    || log.starts_with("Version added: ")
                    || log.starts_with("Active version changed: "),
                "{log}"
            );
        }
    }

    /// `has_project_uuid` follows the project, not its name: true while it
    /// lives, false once deleted.
    #[test]
    fn has_project_uuid_is_true_until_the_project_is_deleted() {
        let mut c = setup_contract();
        owner_context();
        c.create_project("app".to_string(), wasm("https://example.invalid/a.wasm", HASH));
        let uuid = c.get_project(format!("{}/app", accounts(2))).unwrap().uuid;
        assert!(c.has_project_uuid(uuid.clone()));
        assert!(!c.has_project_uuid("p00000000000000ff".to_string()));
        c.delete_project("app".to_string());
        assert!(!c.has_project_uuid(uuid));
    }
}

/// The storage namespace of a run is the contract's to name.
#[cfg(test)]
mod project_uuid_tests {
    use super::*;
    use near_sdk::test_utils::get_logs;

    /// The `project_uuid` the contract announces for request 0.
    fn announced_uuid() -> Option<String> {
        let log = get_logs()
            .into_iter()
            .find(|l| l.starts_with("EVENT_JSON:") && l.contains("execution_requested"))
            .expect("execution_requested event");
        let event: serde_json::Value = serde_json::from_str(&log["EVENT_JSON:".len()..]).unwrap();
        let request_data: serde_json::Value =
            serde_json::from_str(event["data"][0]["request_data"].as_str().unwrap()).unwrap();
        request_data["project_uuid"].as_str().map(str::to_string)
    }

    /// Code given inline runs in no project, whatever uuid the caller names:
    /// naming another project's uuid would otherwise run the caller's code
    /// inside that project's storage.
    #[test]
    fn an_inline_source_runs_in_no_project_whatever_the_caller_names() {
        let mut c = setup_contract();
        testing_env!(get_context(accounts(1), NearToken::from_near(1)).build());
        c.request_execution(
            ExecutionSource::GitHub {
                repo: "https://github.com/eve/app".to_string(),
                commit: "main".to_string(),
                build_target: None,
            },
            None,
            None,
            None,
            None,
            None,
            Some(RequestParams {
                project_uuid: Some("p0000000000000001".to_string()),
                ..Default::default()
            }),
        );
        assert_eq!(announced_uuid(), None);
    }

    /// A Project source runs in its own uuid, whatever the caller names.
    #[test]
    fn a_project_source_runs_in_its_own_uuid() {
        let mut c = setup_contract();
        testing_env!(get_context(accounts(2), NearToken::from_near(1)).build());
        c.create_project(
            "app".to_string(),
            CodeSource::GitHub {
                repo: "github.com/a/b".to_string(),
                commit: "main".to_string(),
                build_target: None,
            },
        );
        let project_id = format!("{}/app", accounts(2));
        let uuid = c.get_project(project_id.clone()).unwrap().uuid;
        testing_env!(get_context(accounts(1), NearToken::from_near(1)).build());
        c.request_execution(
            ExecutionSource::Project { project_id, version_key: None },
            None,
            None,
            None,
            None,
            None,
            Some(RequestParams {
                project_uuid: Some("p00000000000000ff".to_string()),
                ..Default::default()
            }),
        );
        assert_eq!(announced_uuid(), Some(uuid));
    }
}

/// Who a wallet policy's storage deposit goes back to.
///
/// A sponsor pays the deposit of a policy its owner signs. Every refund — the
/// excess at creation, the difference on a shrink, the deposit held on a
/// delete — went to the caller, the owner, who could grow a policy on the
/// sponsor's money and shrink or delete it to keep the NEAR. A beneficiary
/// named at creation now receives them, and only it can hand them on.
mod storage_refund_to_tests {
    use super::*;
    use crate::wallet::StorageItem;
    use ed25519_dalek::{Signer, SigningKey};
    use near_sdk::mock::MockAction;
    use sha2::{Digest, Sha256};

    const PRICE: u128 = 10_000_000_000_000_000_000; // per byte, as in wallet.rs

    fn owner() -> AccountId { accounts(1) }
    fn sponsor() -> AccountId { accounts(2) }
    fn stranger() -> AccountId { accounts(3) }

    fn wallet() -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[9u8; 32]);
        (signing.clone(), format!("ed25519:{}", hex::encode(signing.verifying_key().to_bytes())))
    }

    const VALID_UNTIL: u64 = 4_102_444_800;

    fn sign(signing: &SigningKey, pubkey: &str, data: &str, caller: &AccountId, version: u64) -> String {
        let message = crate::wallet::policy_store_message(pubkey, version, false, false, VALID_UNTIL, data, caller);
        let hash: [u8; 32] = Sha256::digest(message.as_bytes()).into();
        hex::encode(signing.sign(&hash).to_bytes())
    }

    /// Store as `owner()` with `deposit` attached; returns the transfers made.
    fn store(
        c: &mut Contract,
        data: &str,
        deposit: u128,
        refund_to: Option<AccountId>,
    ) -> Vec<(AccountId, u128)> {
        let (signing, pubkey) = wallet();
        // The version this write stores: the last one plus one, a deleted one included.
        let version = c.get_wallet_policy_version(pubkey.clone()) + 1;
        testing_env!(get_context(owner(), NearToken::from_yoctonear(deposit)).build());
        c.store_wallet_policy(
            pubkey.clone(),
            data.to_string(),
            sign(&signing, &pubkey, data, &owner(), version),
            version,
            false,
            VALID_UNTIL,
            refund_to,
            None,
        );
        transfers()
    }

    fn transfers() -> Vec<(AccountId, u128)> {
        near_sdk::test_utils::get_created_receipts()
            .into_iter()
            .flat_map(|r| {
                let to = r.receiver_id.clone();
                r.actions.into_iter().filter_map(move |a| match a {
                    MockAction::Transfer { deposit, .. } => Some((to.clone(), deposit.as_yoctonear())),
                    _ => None,
                })
            })
            .collect()
    }

    fn item() -> StorageItem {
        StorageItem::WalletPolicy { wallet_pubkey: wallet().1 }
    }

    fn cost(c: &Contract, data: &str, beneficiary: Option<AccountId>) -> u128 {
        c.estimate_wallet_policy_cost(wallet().1, data.to_string(), beneficiary).0
    }

    fn held(c: &Contract) -> u128 {
        c.get_wallet_policy(wallet().1).unwrap().storage_deposit.0
    }

    /// The version record's deposit: charged with the first write, never refunded.
    fn meta() -> u128 {
        (40 + 1 + 4 + wallet().1.len() as u128 + 8 + 1) * PRICE
    }

    fn system_events() -> Vec<serde_json::Value> {
        near_sdk::test_utils::get_logs()
            .iter()
            .filter_map(|l| l.strip_prefix("EVENT_JSON:"))
            .filter_map(|j| serde_json::from_str::<serde_json::Value>(j).ok())
            .filter(|e| e["event"] == "system_event")
            .flat_map(|e| e["data"].as_array().cloned().unwrap_or_default())
            .collect()
    }

    const BIG: &str = "A";
    fn big() -> String { BIG.repeat(400) }
    fn small() -> String { BIG.repeat(50) }
    const ONE_NEAR: u128 = 1_000_000_000_000_000_000_000_000;

    /// Without a beneficiary nothing changes: every refund goes to the caller.
    #[test]
    fn without_a_beneficiary_every_refund_goes_to_the_caller() {
        let mut c = setup_contract();
        let need = cost(&c, &big(), None);
        assert_eq!(store(&mut c, &big(), ONE_NEAR, None), vec![(owner(), ONE_NEAR - need)]);
        let view = c.get_wallet_policy(wallet().1).unwrap();
        assert_eq!(view.storage_refund_to, None);
        assert_eq!(view.storage_deposit.0, need - meta(), "the version record is not held as refundable");

        let shrunk = cost(&c, &small(), None);
        assert_eq!(store(&mut c, &small(), 0, None), vec![(owner(), need - meta() - shrunk)]);

        testing_env!(get_context(owner(), NearToken::from_yoctonear(0)).build());
        c.delete_wallet_policy(wallet().1);
        assert_eq!(transfers(), vec![(owner(), shrunk)]);
        let deleted = system_events().into_iter().find(|e| e.get("WalletPolicyDeleted").is_some()).unwrap();
        assert_eq!(deleted["WalletPolicyDeleted"]["refunded_to"], owner().to_string());
    }

    /// A beneficiary named at creation gets the excess of that same call, and
    /// the view says who it is and what is held.
    #[test]
    fn a_beneficiary_named_at_creation_receives_the_excess() {
        let mut c = setup_contract();
        let need = cost(&c, &big(), Some(sponsor()));
        assert_eq!(store(&mut c, &big(), ONE_NEAR, Some(sponsor())), vec![(sponsor(), ONE_NEAR - need)]);
        let view = c.get_wallet_policy(wallet().1).unwrap();
        assert_eq!(view.storage_refund_to, Some(sponsor()));
        assert_eq!(view.storage_deposit.0, need - meta());
        let listed = c.get_wallet_policies_by_owner(owner());
        assert_eq!(listed[0].storage_refund_to, Some(sponsor()));
    }

    /// The owner shrinks the policy: the difference goes to the beneficiary.
    #[test]
    fn a_shrink_refunds_the_beneficiary_not_the_owner() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, Some(sponsor()));
        let before = held(&c);
        let after = cost(&c, &small(), Some(sponsor()));
        assert_eq!(store(&mut c, &small(), 0, None), vec![(sponsor(), before - after)]);
        assert_eq!(held(&c), after);
    }

    /// Naming a beneficiary on an update is refused, not ignored.
    #[test]
    #[should_panic(expected = "storage_refund_to is set when the policy is created")]
    fn an_update_cannot_name_a_beneficiary() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, Some(sponsor()));
        store(&mut c, &small(), 0, Some(owner()));
    }

    /// The same, for a policy created without one: the owner may not slip one
    /// in through an update either.
    #[test]
    #[should_panic(expected = "storage_refund_to is set when the policy is created")]
    fn an_update_of_a_policy_without_one_cannot_name_one_either() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, None);
        store(&mut c, &small(), ONE_NEAR, Some(sponsor()));
    }

    /// The owner deletes: the deposit held goes to the beneficiary, and a
    /// policy created again under the key starts without one.
    #[test]
    fn a_delete_refunds_the_beneficiary_and_forgets_it() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, Some(sponsor()));
        let deposit = held(&c);
        testing_env!(get_context(owner(), NearToken::from_yoctonear(0)).build());
        c.delete_wallet_policy(wallet().1);
        assert_eq!(transfers(), vec![(sponsor(), deposit)]);
        let deleted = system_events().into_iter().find(|e| e.get("WalletPolicyDeleted").is_some()).unwrap();
        assert_eq!(deleted["WalletPolicyDeleted"]["refunded_to"], sponsor().to_string());
        assert!(c.get_wallet_policy(wallet().1).is_none());

        store(&mut c, &big(), ONE_NEAR, None);
        assert_eq!(c.get_wallet_policy(wallet().1).unwrap().storage_refund_to, None);
    }

    fn set(c: &mut Contract, caller: AccountId, to: AccountId) -> Vec<(AccountId, u128)> {
        testing_env!(get_context(caller, NearToken::from_yoctonear(0)).build());
        c.set_storage_refund_to(item(), to);
        transfers()
    }

    /// The beneficiary hands the refunds on — here to the owner, which is how
    /// a sponsor gives the deposit back. Nothing moves and nothing is charged:
    /// the record keeps its size. From then on refunds go to the new one.
    #[test]
    fn the_beneficiary_hands_the_refunds_on() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, Some(sponsor()));
        let held_before = held(&c);

        assert_eq!(set(&mut c, sponsor(), owner()), vec![]);
        assert_eq!(c.get_wallet_policy(wallet().1).unwrap().storage_refund_to, Some(owner()));
        assert_eq!(held(&c), held_before, "the record keeps its size");
        let changed = system_events().into_iter().find(|e| e.get("StorageRefundToChanged").is_some()).unwrap();
        assert_eq!(changed["StorageRefundToChanged"]["storage_refund_to"], owner().to_string());

        let shrunk = cost(&c, &small(), Some(owner()));
        assert_eq!(store(&mut c, &small(), 0, None), vec![(owner(), held_before - shrunk)]);
    }

    #[test]
    #[should_panic(expected = "Only the storage beneficiary")]
    fn the_owner_cannot_change_a_beneficiary() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, Some(sponsor()));
        set(&mut c, owner(), owner());
    }

    #[test]
    #[should_panic(expected = "Only the storage beneficiary")]
    fn a_stranger_cannot_change_a_beneficiary() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, Some(sponsor()));
        set(&mut c, stranger(), stranger());
    }

    /// A policy created without one never gets one — not even from its owner.
    #[test]
    #[should_panic(expected = "named only when the item is created")]
    fn a_policy_created_without_a_beneficiary_never_gets_one() {
        let mut c = setup_contract();
        store(&mut c, &big(), ONE_NEAR, None);
        set(&mut c, owner(), sponsor());
    }

    #[test]
    #[should_panic(expected = "No storage beneficiary is set for this item")]
    fn there_is_no_beneficiary_for_a_policy_that_does_not_exist() {
        let mut c = setup_contract();
        set(&mut c, sponsor(), sponsor());
    }

    /// The estimate counts the record exactly as the store charges it.
    #[test]
    fn the_estimate_with_a_beneficiary_is_the_charge() {
        let mut c = setup_contract();
        let with = cost(&c, &big(), Some(sponsor()));
        let without = cost(&c, &big(), None);
        let key = wallet().1;
        // Record overhead, the map's prefix, the `StorageItem` tag and the key,
        // and an account id at its longest.
        let expected_record = (40 + 1 + 1 + 4 + key.len() as u128 + 4 + 64) * PRICE;
        assert_eq!(with - without, expected_record);
        store(&mut c, &big(), with, Some(sponsor()));
        assert_eq!(held(&c), with - meta());
    }

    #[test]
    #[should_panic(expected = "Insufficient storage deposit")]
    fn a_deposit_without_the_record_is_not_enough_with_a_beneficiary() {
        let mut c = setup_contract();
        let without = cost(&c, &big(), None);
        store(&mut c, &big(), without, Some(sponsor()));
    }
}

#[cfg(test)]
mod project_storage_tests {
    use super::*;
    use near_sdk::test_utils::get_logs;

    fn ctx(predecessor: AccountId, deposit: NearToken) -> VMContextBuilder {
        let mut b = VMContextBuilder::new();
        b.predecessor_account_id(predecessor).attached_deposit(deposit);
        b
    }

    /// A new call's context that keeps the storage the calls before it used:
    /// `testing_env!` otherwise starts the count again.
    fn next_call(predecessor: AccountId, deposit: NearToken) -> near_sdk::VMContext {
        ctx(predecessor, deposit).storage_usage(env::storage_usage()).build()
    }

    /// The longest GitHub source the contract accepts, with commit `n`.
    fn long_source(n: u32) -> CodeSource {
        CodeSource::GitHub {
            repo: format!("https://github.com/{}", "r".repeat(480)),
            commit: format!("{n:0>256}"),
            build_target: Some("wasm32-wasip2".to_string()),
        }
    }

    /// The refund the last `delete_project` logged.
    fn logged_refund() -> u128 {
        get_logs()
            .iter()
            .find_map(|l| l.split("refund=").nth(1))
            .expect("delete_project logs its refund")
            .parse()
            .expect("a number")
    }

    /// A project and its versions pay for every byte they write, measured
    /// rather than estimated, and deleting the project frees every one of
    /// them and gives back every deposit: nothing is left at the contract's
    /// cost.
    #[test]
    fn a_project_pays_for_every_byte_and_frees_them_all_when_deleted() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        let before = env::storage_usage();
        c.create_project("app".to_string(), long_source(0));
        for n in 1..=3 {
            c.add_version("app".to_string(), long_source(n), false);
        }
        let written = env::storage_usage() - before;

        c.delete_project("app".to_string());
        assert_eq!(env::storage_usage(), before, "every byte the project wrote is freed");
        assert!(
            logged_refund() >= written as u128 * STORAGE_PRICE_PER_BYTE,
            "the deposits held, and given back, cover every byte written"
        );
    }

    /// Making a version with a longer key active grows the project record by
    /// no more than the key, which the version's deposit already holds: the
    /// call needs no deposit, and the contract holds at least what it stores.
    #[test]
    fn a_longer_active_version_key_is_already_paid_for() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        let before = env::storage_usage();
        c.create_project(
            "app".to_string(),
            CodeSource::WasmUrl {
                url: "https://example.invalid/app.wasm".to_string(),
                hash: "ab".repeat(32),
                build_target: None,
            },
        );
        c.add_version("app".to_string(), long_source(1), false);
        let key = c
            .list_versions(format!("{}/app", accounts(1)), None, None)
            .into_iter()
            .map(|v| v.wasm_hash)
            .max_by_key(|k| k.len())
            .unwrap();

        testing_env!(next_call(accounts(1), NearToken::from_near(0)));
        c.set_active_version("app".to_string(), key);
        let stored = (env::storage_usage() - before) as u128 * STORAGE_PRICE_PER_BYTE;

        c.delete_project("app".to_string());
        assert!(logged_refund() >= stored, "the deposits held cover every byte stored");
    }

    /// A version made active over a longer key shrinks the project record;
    /// the shrink pays for nothing. Switching back and forth between a long
    /// active key and new short versions leaves every byte paid for.
    #[test]
    fn a_shrinking_project_record_does_not_pay_for_a_version() {
        testing_env!(ctx(accounts(0), NearToken::from_near(0)).build());
        let mut c = Contract::new(accounts(0), Some(accounts(0)), None, None);

        testing_env!(ctx(accounts(1), NearToken::from_near(1)).build());
        let before = env::storage_usage();
        c.create_project("app".to_string(), long_source(0));
        let long_key = c
            .list_versions(format!("{}/app", accounts(1)), None, None)
            .into_iter()
            .map(|v| v.wasm_hash)
            .max_by_key(|k| k.len())
            .unwrap();
        for n in 1..=20u32 {
            testing_env!(next_call(accounts(1), NearToken::from_near(1)));
            c.add_version(
                "app".to_string(),
                CodeSource::WasmUrl {
                    url: "https://example.invalid/app.wasm".to_string(),
                    hash: format!("{n:0>64}"),
                    build_target: None,
                },
                true,
            );
            testing_env!(next_call(accounts(1), NearToken::from_near(0)));
            c.set_active_version("app".to_string(), long_key.clone());
        }
        let stored = (env::storage_usage() - before) as u128 * STORAGE_PRICE_PER_BYTE;

        c.delete_project("app".to_string());
        assert!(
            logged_refund() >= stored,
            "the deposits held ({}) cover every byte stored ({stored})",
            logged_refund()
        );
    }
}

/// What a row is charged against what it writes, measured by the runtime's own
/// `storage_usage` rather than estimated: every record a store brings into
/// being is paid for, the estimate is the charge, and a delete frees every
/// byte and returns what the row paid.
#[cfg(test)]
mod measured_storage_tests {
    use super::*;
    use crate::wallet::StorageItem;
    use ed25519_dalek::{Signer, SigningKey};
    use near_sdk::mock::MockAction;
    use sha2::{Digest, Sha256};

    const PRICE: u128 = STORAGE_PRICE_PER_BYTE;
    const VALID_UNTIL: u64 = 4_102_444_800;

    /// An account id at the longest NEAR admits.
    fn longest_account(c: char) -> AccountId {
        c.to_string().repeat(64).parse().unwrap()
    }

    fn wasm_hash_accessor() -> SecretAccessor {
        SecretAccessor::WasmHash { hash: "ab".repeat(32) }
    }

    /// The longest repository and branch a secret may name.
    fn longest_repo_accessor() -> SecretAccessor {
        let prefix = "ssh://git@github.com/";
        SecretAccessor::Repo {
            repo: format!("{prefix}{}", "r".repeat(crate::secrets::MAX_SECRET_REPO_BYTES - prefix.len())),
            branch: Some("b".repeat(255)),
        }
    }

    fn whitelist(n: usize) -> types::AccessCondition {
        types::AccessCondition::Whitelist {
            accounts: (0..n).map(|i| format!("{i:0>64}").parse().unwrap()).collect(),
        }
    }

    /// A context for `caller` with `deposit`, keeping the storage count the
    /// calls before it reached.
    fn call(caller: &AccountId, deposit: u128) {
        testing_env!(get_context(caller.clone(), NearToken::from_yoctonear(deposit))
            .storage_usage(env::storage_usage())
            .build());
    }

    fn transfers() -> Vec<(AccountId, u128)> {
        near_sdk::test_utils::get_created_receipts()
            .into_iter()
            .flat_map(|r| {
                let to = r.receiver_id.clone();
                r.actions.into_iter().filter_map(move |a| match a {
                    MockAction::Transfer { deposit, .. } => Some((to.clone(), deposit.as_yoctonear())),
                    _ => None,
                })
            })
            .collect()
    }

    /// Bytes of the owner's secrets index record (`user_secrets_index`).
    fn secrets_index_header(owner: &AccountId) -> u64 {
        let set_prefix = borsh_len(&StorageKey::UserSecretsList { account_id: owner.clone() });
        unordered_set_header_bytes(borsh_len(owner), set_prefix)
    }

    struct Stored {
        estimate: u128,
        charged: u128,
        written: u64,
    }

    /// `store_secrets` as `owner` with exactly the estimate attached; what the
    /// estimate quoted, what the row holds, and what the call wrote.
    fn store(
        c: &mut Contract,
        owner: &AccountId,
        accessor: SecretAccessor,
        profile: &str,
        data: &str,
        access: types::AccessCondition,
        vault: Option<AccountId>,
    ) -> Stored {
        let estimate = c
            .estimate_storage_cost(
                accessor.clone(),
                profile.to_string(),
                owner.clone(),
                data.to_string(),
                access.clone(),
                vault.clone(),
            )
            .0;
        call(owner, estimate);
        let before = env::storage_usage();
        c.store_secrets(accessor.clone(), profile.to_string(), data.to_string(), access, vault);
        let written = env::storage_usage() - before;
        assert!(transfers().is_empty(), "the estimate is the charge: nothing comes back");
        let charged = c
            .get_secrets(accessor, profile.to_string(), owner.clone())
            .unwrap()
            .storage_deposit
            .0;
        println!(
            "{profile}: written {written} B, charged {} B, estimate {} B",
            charged / PRICE,
            estimate / PRICE
        );
        Stored { estimate, charged, written }
    }

    /// A first secret is charged exactly the bytes it writes — the row, both
    /// records of its index element, the index's own record — whatever the
    /// shape: a short ordinary row, the longest key the contract takes, a
    /// whitelist of a hundred accounts at their longest (priced by its borsh
    /// size, which is what is stored).
    #[test]
    fn a_first_secret_is_charged_exactly_what_it_writes() {
        let cases: Vec<(AccountId, SecretAccessor, String, String, types::AccessCondition)> = vec![
            (accounts(1), wasm_hash_accessor(), "default".into(), "c".repeat(400), types::AccessCondition::AllowAll),
            (
                longest_account('o'),
                longest_repo_accessor(),
                "p".repeat(64),
                "c".repeat(400),
                types::AccessCondition::AllowAll,
            ),
            (accounts(2), wasm_hash_accessor(), "wl".into(), "c".repeat(400), whitelist(100)),
            (longest_account('w'), longest_repo_accessor(), "w".repeat(64), "c".repeat(4000), whitelist(100)),
        ];
        for (owner, accessor, profile, data, access) in cases {
            let mut c = setup_contract();
            let s = store(&mut c, &owner, accessor, &profile, &data, access, None);
            assert_eq!(s.charged, s.estimate, "{profile}: the row holds what the estimate quoted");
            assert_eq!(s.charged, s.written as u128 * PRICE, "{profile}: charged exactly the bytes written");
        }
    }

    /// The owner's second secret finds the index record already there and
    /// writes everything else; it is charged that record once more, so the
    /// row deleted last has always funded it. That record is the whole margin.
    #[test]
    fn a_later_secret_is_charged_what_it_writes_plus_the_index_record() {
        let mut c = setup_contract();
        let owner = longest_account('o');
        store(&mut c, &owner, wasm_hash_accessor(), "first", "c", types::AccessCondition::AllowAll, None);
        let s = store(&mut c, &owner, longest_repo_accessor(), "second", "c".repeat(400).as_str(), whitelist(10), None);
        let header = secrets_index_header(&owner);
        assert_eq!(s.charged, s.estimate);
        assert_eq!(s.charged, (s.written + header) as u128 * PRICE);
        println!("index record charged again: {header} B");
    }

    /// A vault binding is charged with its key at the row's and the vault at
    /// the longest an account id can be: the margin is that account's slack.
    #[test]
    fn a_vault_binding_is_charged_what_it_writes_plus_the_account_slack() {
        let mut c = setup_contract();
        let owner = accounts(1);
        let vault: AccountId = "vault.near".parse().unwrap();
        let s = store(
            &mut c,
            &owner,
            wasm_hash_accessor(),
            "bound",
            "c".repeat(400).as_str(),
            types::AccessCondition::AllowAll,
            Some(vault.clone()),
        );
        assert_eq!(s.charged, s.estimate);
        let slack = MAX_ACCOUNT_ID_BYTES - vault.as_str().len() as u64;
        assert_eq!(s.charged, (s.written + slack) as u128 * PRICE);
    }

    /// The payer of an agent's secret pays what the estimate for the agent
    /// quotes, which is every byte the store writes under the agent's index.
    #[test]
    fn an_agent_secret_is_charged_exactly_what_it_writes() {
        let mut c = setup_contract();
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let agent_pubkey = format!("ed25519:{}", hex::encode(signing.verifying_key().to_bytes()));
        let agent = crate::wallet::implicit_account_of(&agent_pubkey);
        let payer = accounts(2);
        let accessor = wasm_hash_accessor();
        let data = "c".repeat(400);
        let access = types::AccessCondition::AllowAll;

        let message =
            crate::secrets::secret_store_message(&agent_pubkey, &accessor, "agent", &data, &payer, None, &access);
        let hash: [u8; 32] = Sha256::digest(message.as_bytes()).into();
        let signature = hex::encode(signing.sign(&hash).to_bytes());

        let estimate = c
            .estimate_storage_cost(accessor.clone(), "agent".into(), agent.clone(), data.clone(), access.clone(), None)
            .0;
        call(&payer, estimate);
        let before = env::storage_usage();
        c.store_agent_secret(agent_pubkey, accessor.clone(), "agent".into(), data, access, None, signature);
        let written = env::storage_usage() - before;
        let charged = c.get_secrets(accessor, "agent".into(), agent).unwrap().storage_deposit.0;
        assert_eq!(charged, estimate);
        assert_eq!(charged, written as u128 * PRICE);
    }

    /// `update_access` prices the new condition as a store would: a row whose
    /// whitelist grows is charged exactly the growth, and the estimate for the
    /// row with the new condition is what it then holds.
    #[test]
    fn an_access_update_is_charged_what_the_condition_grows_by() {
        let mut c = setup_contract();
        let owner = accounts(1);
        let first = store(&mut c, &owner, wasm_hash_accessor(), "acl", "c", whitelist(1), None);

        let estimate = c
            .estimate_storage_cost(wasm_hash_accessor(), "acl".into(), owner.clone(), "c".into(), whitelist(50), None)
            .0;
        call(&owner, estimate - first.charged);
        let before = env::storage_usage();
        c.update_access(wasm_hash_accessor(), "acl".into(), whitelist(50));
        let grown = env::storage_usage() - before;
        let held = c.get_secrets(wasm_hash_accessor(), "acl".into(), owner).unwrap().storage_deposit.0;
        assert_eq!(held, estimate);
        assert_eq!(held - first.charged, grown as u128 * PRICE);
        assert!(transfers().is_empty());
    }

    /// A delete frees every byte the row wrote and returns the deposit the row
    /// HOLDS, whatever formula priced it: a row stored at an older, lower price
    /// gets back exactly that price, and an update of it counts that deposit
    /// towards the new one.
    #[test]
    fn a_row_refunds_and_counts_the_deposit_it_holds() {
        let mut c = setup_contract();
        let owner = accounts(1);
        let before = env::storage_usage();
        let s = store(&mut c, &owner, wasm_hash_accessor(), "old", "c", types::AccessCondition::AllowAll, None);

        // The deposit an older formula charged this row.
        let key = SecretKey { accessor: wasm_hash_accessor(), profile: "old".into(), owner: owner.clone() };
        let mut row = c.secrets_storage.get(&key).unwrap();
        let legacy = s.charged - 300 * PRICE;
        row.storage_deposit = legacy;
        c.secrets_storage.insert(&key, &row);

        // An update counts the deposit held and asks only for the difference.
        call(&owner, s.estimate - legacy);
        c.update_access(wasm_hash_accessor(), "old".into(), types::AccessCondition::AllowAll);
        assert!(transfers().is_empty());
        assert_eq!(c.secrets_storage.get(&key).unwrap().storage_deposit, s.estimate);

        // Back to the older deposit, then deleted: that deposit comes back.
        let mut row = c.secrets_storage.get(&key).unwrap();
        row.storage_deposit = legacy;
        c.secrets_storage.insert(&key, &row);
        call(&owner, 0);
        c.delete_secrets(wasm_hash_accessor(), "old".into());
        assert_eq!(transfers(), vec![(owner, legacy)]);
        assert_eq!(env::storage_usage(), before, "every byte the row wrote is freed");
    }

    #[test]
    fn a_repository_at_the_bound_is_stored() {
        let mut c = setup_contract();
        let s = store(&mut c, &accounts(1), longest_repo_accessor(), "edge", "c", types::AccessCondition::AllowAll, None);
        assert_eq!(s.charged, s.written as u128 * PRICE);
    }

    fn over_long_repo() -> SecretAccessor {
        SecretAccessor::Repo { repo: "r".repeat(crate::secrets::MAX_SECRET_REPO_BYTES + 1), branch: None }
    }

    #[test]
    #[should_panic(expected = "Repository too long: 257 bytes, at most 256")]
    fn a_repository_past_the_bound_is_refused() {
        let mut c = setup_contract();
        call(&accounts(1), PRICE * 100_000);
        c.store_secrets(over_long_repo(), "x".into(), "c".into(), types::AccessCondition::AllowAll, None);
    }

    #[test]
    #[should_panic(expected = "Repository too long: 257 bytes, at most 256")]
    fn a_repository_past_the_bound_is_not_quoted() {
        let c = setup_contract();
        c.estimate_storage_cost(over_long_repo(), "x".into(), accounts(1), "c".into(), types::AccessCondition::AllowAll, None);
    }

    /// A wallet of its own for each store: the mocked chain keeps its state
    /// from one contract instance to the next.
    fn policy_wallet(seed: u8) -> (SigningKey, String) {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        (signing.clone(), format!("ed25519:{}", hex::encode(signing.verifying_key().to_bytes())))
    }

    /// Bytes of the wallet's version record, which the write charges apart
    /// (`policy_meta_deposit`) and never refunds.
    fn policy_meta_record(wallet_pubkey: &str) -> u64 {
        40 + 1 + 4 + wallet_pubkey.len() as u64 + 8 + 1
    }

    /// `store_wallet_policy` as `owner` with exactly the estimate attached;
    /// the deposit the policy holds and the bytes the policy wrote, its
    /// version record left out. On a wallet's first write the estimate is the
    /// policy's deposit plus the version record at its true size.
    fn store_policy(
        c: &mut Contract,
        owner: &AccountId,
        signing: &SigningKey,
        pubkey: &str,
        data: &str,
        refund_to: Option<AccountId>,
    ) -> (u128, u64) {
        let version = c.get_wallet_policy_version(pubkey.to_string()) + 1;
        let estimate = c.estimate_wallet_policy_cost(pubkey.to_string(), data.to_string(), refund_to.clone()).0;
        let message = crate::wallet::policy_store_message(pubkey, version, false, false, VALID_UNTIL, data, owner);
        let hash: [u8; 32] = Sha256::digest(message.as_bytes()).into();
        let signature = hex::encode(signing.sign(&hash).to_bytes());
        let first_write = version == 1;

        call(owner, estimate);
        let before = env::storage_usage();
        c.store_wallet_policy(pubkey.to_string(), data.to_string(), signature, version, false, VALID_UNTIL, refund_to, None);
        let written = env::storage_usage() - before;
        assert!(transfers().is_empty(), "the estimate is the charge: nothing comes back");

        let held = c.get_wallet_policy(pubkey.to_string()).unwrap().storage_deposit.0;
        let meta = if first_write { policy_meta_record(pubkey) } else { 0 };
        assert_eq!(estimate - held, meta as u128 * PRICE, "the version record is charged its bytes");
        let policy_bytes = written - meta;
        println!(
            "policy by {} B owner: written {policy_bytes} B, charged {} B",
            owner.as_str().len(),
            held / PRICE
        );
        (held, policy_bytes)
    }

    /// A wallet policy is charged its entry, the beneficiary's record and its
    /// element in the owner's index plus the index's own record, with the
    /// owner quoted at the longest account id: for an owner of that length the
    /// charge is exactly the bytes written, for a shorter one it is the bytes
    /// written plus the owner's slack at each of its six places.
    #[test]
    fn a_wallet_policy_is_charged_what_it_writes() {
        let data = "A".repeat(2000);

        let mut c = setup_contract();
        let (signing, pubkey) = policy_wallet(11);
        let longest = longest_account('o');
        let (held, written) = store_policy(&mut c, &longest, &signing, &pubkey, &data, None);
        assert_eq!(held, written as u128 * PRICE);

        let mut c = setup_contract();
        let (signing, pubkey) = policy_wallet(12);
        let short = accounts(1);
        let (held, written) = store_policy(&mut c, &short, &signing, &pubkey, &data, None);
        let slack = 6 * (MAX_ACCOUNT_ID_BYTES - short.as_str().len() as u64);
        assert_eq!(held, (written + slack) as u128 * PRICE);

        // A beneficiary's record adds its account's slack once more.
        let mut c = setup_contract();
        let (signing, pubkey) = policy_wallet(13);
        let (owner, sponsor) = (accounts(3), accounts(2));
        let (held, written) = store_policy(&mut c, &owner, &signing, &pubkey, &data, Some(sponsor.clone()));
        let slack = 6 * (MAX_ACCOUNT_ID_BYTES - owner.as_str().len() as u64)
            + (MAX_ACCOUNT_ID_BYTES - sponsor.as_str().len() as u64);
        assert_eq!(held, (written + slack) as u128 * PRICE);
        assert!(c.storage_refund_to.get(&StorageItem::WalletPolicy { wallet_pubkey: pubkey }).is_some());
    }

    /// A delete frees every byte the policy wrote — the version record stays,
    /// as it is meant to — and returns the deposit it holds.
    #[test]
    fn a_wallet_policy_delete_frees_its_bytes_and_returns_its_deposit() {
        let mut c = setup_contract();
        let owner = longest_account('o');
        let (signing, pubkey) = policy_wallet(14);
        let before = env::storage_usage();
        let (held, _) = store_policy(&mut c, &owner, &signing, &pubkey, "A", None);
        call(&owner, 0);
        c.delete_wallet_policy(pubkey.clone());
        assert_eq!(transfers(), vec![(owner, held)]);
        assert_eq!(env::storage_usage() - before, policy_meta_record(&pubkey));
    }
}
