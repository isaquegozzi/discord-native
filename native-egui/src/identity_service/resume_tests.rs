// Included in the private synthetic service test harness. All HTTP is loopback;
// no real OAuth provider, browser, account, device or screen is contacted.

async fn resume_request(
    h: &Harness,
    client: &ClientIdentity,
    grant: &AuthorityAttestation,
) -> reqwest::Response {
    h.http
        .post(format!("{}/v1/identity/resume", h.base))
        .json(&RevokeRequest {
            attestation: grant.clone(),
            proof: client.proof(grant, 5, None, &[]),
        })
        .send()
        .await
        .unwrap()
}

fn expire_media_grant(h: &Harness, grant: &AuthorityAttestation) -> AuthorityAttestation {
    let mut expired = grant.clone();
    expired.issued_ms = now_ms() - CLAIM_TTL_MS - 2;
    expired.expires_ms = now_ms() - 1;
    let bytes = expired.signing_message();
    expired
        .signature
        .copy_from_slice(h.service.shared.signer.sign(&bytes).as_ref());
    let mut inner = h.service.shared.inner.lock().unwrap();
    inner.grants.insert(expired.nonce, expired.clone());
    inner.oauth_sessions.get_mut(&expired.peer).unwrap().grant = expired.clone();
    expired
}

#[tokio::test]
async fn resume_rechecks_provider_after_media_expiry_and_rotates_the_grant() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let client = ClientIdentity::new();
    let grant = issue(&h, &client, 42, h.room).await;
    let previous = expire_media_grant(&h, &grant);
    let old_poll = RelayPoll {
        attestation: previous.clone(),
        proof: client.proof(&previous, 2, None, &[]),
    };
    assert_eq!(
        h.http
            .post(format!("{}/v1/relay/poll", h.base))
            .json(&old_poll)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.provider.calls.load(SeqCst), 1);
    let response = resume_request(&h, &client, &previous).await;
    assert_eq!(response.status(), StatusCode::OK);
    let fresh = response.json::<ClaimResponse>().await.unwrap().attestation;
    fresh
        .verify(
            h.service.authority_public_key(),
            [9; 32],
            h.room.as_voice_room(),
            now_ms(),
        )
        .unwrap();
    assert_ne!(fresh.nonce, previous.nonce);
    assert_eq!(fresh.user_id, previous.user_id);
    assert_eq!(fresh.peer, previous.peer);
    assert!(fresh.expires_ms - fresh.issued_ms <= CLAIM_TTL_MS);
    assert_eq!(h.provider.calls.load(SeqCst), 2);
    let recovered = resume_request(&h, &client, &previous).await;
    assert_eq!(recovered.status(), StatusCode::OK,
        "a lost HTTP response can recover the same issuer-signed grant with fresh PoP");
    let snapshot = recovered.json::<ClaimResponse>().await.unwrap().attestation;
    assert_eq!(snapshot, fresh);
    assert_eq!(
        h.provider.calls.load(SeqCst),
        2,
        "old snapshot cannot cause provider traffic"
    );
    // Recovery does not revive the old nonce as media permission.
    assert_eq!(h.http.post(format!("{}/v1/relay/poll",h.base)).json(&RelayPoll {
        attestation:previous.clone(), proof:client.proof(&previous,2,None,&[]),
    }).send().await.unwrap().status(),StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn lost_claim_response_recovers_same_grant_only_until_revoke() {
    use std::sync::atomic::Ordering::SeqCst;
    let h=harness().await;
    let client=ClientIdentity::new();
    let stranger=ClientIdentity::new();
    let start=begin(&h,&client,h.room).await;
    assert!(start.expires_ms>now_ms(),
        "issuer must advertise the actual browser-flow deadline");
    assert_eq!(authorize(&h,&start,"code-42").await,StatusCode::OK);
    let issued=finish(&h,&client,&start,h.room).await;
    assert_eq!(issued.status(),StatusCode::OK);
    let grant=issued.json::<ClaimResponse>().await.unwrap().attestation;
    let repeat=finish(&h,&client,&start,h.room).await;
    assert_eq!(repeat.status(),StatusCode::OK,
        "a consumed, successfully issued flow can return its signed response again");
    assert_eq!(repeat.json::<ClaimResponse>().await.unwrap().attestation,grant);
    assert_eq!(h.provider.calls.load(SeqCst),1,
        "retrying a lost claim result must not reauthorize or mint a new grant");
    assert_eq!(finish(&h,&stranger,&start,h.room).await.status(),
        StatusCode::UNAUTHORIZED,"a different Native key cannot recover the claim");
    {
        let mut inner=h.service.shared.inner.lock().unwrap();
        inner.revoke(grant.nonce);
    }
    assert_eq!(finish(&h,&client,&start,h.room).await.status(),
        StatusCode::UNAUTHORIZED,"revoke must cancel response recovery too");
}

#[tokio::test]
async fn authenticated_resume_extends_existing_room_deadline_without_rotating_scope() {
    use std::sync::atomic::Ordering::SeqCst;
    let h=harness().await;
    let client=ClientIdentity::new();
    let old=issue(&h,&client,42,h.room).await;
    let almost_expired=now_ms().saturating_add(5_000);
    {
        let mut inner=h.service.shared.inner.lock().unwrap();
        inner.rooms.get_mut(&(h.room.guild,h.room.channel)).unwrap().expires_ms=almost_expired;
    }
    let reply=resume_request(&h,&client,&old).await;
    assert_eq!(reply.status(),StatusCode::OK);
    let renewed=reply.json::<ClaimResponse>().await.unwrap().attestation;
    let now=now_ms();
    let inner=h.service.shared.inner.lock().unwrap();
    let room=inner.rooms.get(&(h.room.guild,h.room.channel)).unwrap();
    assert_eq!(room.scope,h.room,
        "authenticated renewal preserves call/generation/epoch and peer bindings");
    assert!(room.expires_ms > almost_expired);
    assert!(room.expires_ms >= now.saturating_add(ROOM_TTL_MS-2_000));
    assert!(room.expires_ms <= now.saturating_add(ROOM_TTL_MS+2_000));
    assert_eq!(renewed.room,h.room);
    assert!(renewed.expires_ms <= renewed.issued_ms+CLAIM_TTL_MS);
    assert_eq!(h.provider.calls.load(SeqCst),2,
        "room continuation must require a fresh real provider recheck");
}

#[tokio::test]
async fn resume_rejects_foreign_key_scope_action_and_replayed_proof() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let client = ClientIdentity::new();
    let stranger = ClientIdentity::new();
    let grant = issue(&h, &client, 42, h.room).await;
    assert_eq!(
        resume_request(&h, &stranger, &grant).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let mut wrong_room = grant.clone();
    wrong_room.room.channel += 1;
    assert_eq!(
        resume_request(&h, &client, &wrong_room).await.status(),
        StatusCode::UNAUTHORIZED
    );
    let wrong_action = RevokeRequest {
        attestation: grant.clone(),
        proof: client.proof(&grant, 2, None, &[]),
    };
    assert_eq!(
        h.http
            .post(format!("{}/v1/identity/resume", h.base))
            .json(&wrong_action)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.provider.calls.load(SeqCst), 1);
    h.provider.deny.store(true, SeqCst);
    let proof = client.proof(&grant, 5, None, &[]);
    let body = RevokeRequest {
        attestation: grant.clone(),
        proof,
    };
    assert_eq!(
        h.http
            .post(format!("{}/v1/identity/resume", h.base))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        h.http
            .post(format!("{}/v1/identity/resume", h.base))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.provider.calls.load(SeqCst), 2);
}

#[tokio::test]
async fn revoked_provider_or_changed_account_retires_the_session() {
    use std::sync::atomic::Ordering::SeqCst;
    for changed_account in [false, true] {
        let h = harness().await;
        let client = ClientIdentity::new();
        let grant = issue(&h, &client, 42, h.room).await;
        if changed_account {
            h.provider.override_id.store(99, SeqCst);
        } else {
            h.provider.deny.store(true, SeqCst);
        }
        assert_eq!(
            resume_request(&h, &client, &grant).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let inner = h.service.shared.inner.lock().unwrap();
        assert!(inner.oauth_sessions.is_empty());
        assert!(inner.grants.is_empty());
    }
}

#[tokio::test]
async fn expired_oauth_or_room_never_resumes_or_queries_provider() {
    use std::sync::atomic::Ordering::SeqCst;
    for expired_room in [false, true] {
        let h = harness().await;
        let client = ClientIdentity::new();
        let grant = issue(&h, &client, 42, h.room).await;
        {
            let mut inner = h.service.shared.inner.lock().unwrap();
            if expired_room {
                inner.rooms.get_mut(&(12, 34)).unwrap().expires_ms = now_ms() - 1;
            } else {
                let context = inner.oauth_sessions.get_mut(&grant.peer).unwrap();
                Arc::get_mut(&mut context.credential).unwrap().expires_ms = now_ms() - 1;
            }
        }
        assert_eq!(
            resume_request(&h, &client, &grant).await.status(),
            StatusCode::UNAUTHORIZED
        );
        assert_eq!(h.provider.calls.load(SeqCst), 1);
    }
}

#[tokio::test]
async fn revocation_during_provider_io_prevents_late_session_resurrection() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let client = ClientIdentity::new();
    let grant = expire_media_grant(&h, &issue(&h, &client, 42, h.room).await);
    h.provider.pause.store(true, SeqCst);
    let body = RevokeRequest {
        attestation: grant.clone(),
        proof: client.proof(&grant, 5, None, &[]),
    };
    let state = h.service.shared.clone();
    let pending = tokio::spawn(async move { resume(State(state), Json(body)).await });
    tokio::time::timeout(Duration::from_secs(2), h.provider.entered.notified())
        .await
        .unwrap();
    let result = revoke(
        State(h.service.shared.clone()),
        Json(RevokeRequest {
            attestation: grant.clone(),
            proof: client.proof(&grant, 3, None, &[]),
        }),
    )
    .await;
    assert_eq!(result.ok(), Some(StatusCode::NO_CONTENT));
    h.provider.release.notify_one();
    let result = tokio::time::timeout(Duration::from_secs(2), pending)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        result.err().map(|failure| failure.0),
        Some(StatusCode::UNAUTHORIZED)
    );
    let inner = h.service.shared.inner.lock().unwrap();
    assert!(inner.oauth_sessions.is_empty());
    assert!(inner.grants.is_empty());
}

#[tokio::test]
async fn cancelled_resume_clears_inflight_state_without_reviving_revoked_sessions() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let client = ClientIdentity::new();
    let grant = issue(&h, &client, 42, h.room).await;
    h.provider.pause.store(true, SeqCst);
    let body = RevokeRequest {
        attestation: grant.clone(),
        proof: client.proof(&grant, 5, None, &[]),
    };
    let state = h.service.shared.clone();
    let pending = tokio::spawn(async move { resume(State(state), Json(body)).await });
    tokio::time::timeout(Duration::from_secs(2), h.provider.entered.notified())
        .await
        .unwrap();
    assert_eq!(
        resume_request(&h, &client, &grant).await.status(),
        StatusCode::CONFLICT
    );
    pending.abort();
    assert!(matches!(pending.await, Err(error) if error.is_cancelled()));
    h.provider.pause.store(false, SeqCst);
    h.provider.release.notify_one();
    assert!(
        h.service
            .shared
            .inner
            .lock()
            .unwrap()
            .oauth_sessions
            .get(&grant.peer)
            .unwrap()
            .resuming
            .is_none()
    );
    assert_eq!(
        resume_request(&h, &client, &grant).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn transient_provider_failure_keeps_session_but_replayed_proof_is_denied() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let client = ClientIdentity::new();
    let grant = issue(&h, &client, 42, h.room).await;
    h.provider.unavailable.store(true, SeqCst);
    let body = RevokeRequest {
        attestation: grant.clone(),
        proof: client.proof(&grant, 5, None, &[]),
    };
    assert_eq!(
        h.http
            .post(format!("{}/v1/identity/resume", h.base))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_GATEWAY
    );
    assert!(
        h.service
            .shared
            .inner
            .lock()
            .unwrap()
            .oauth_sessions
            .get(&grant.peer)
            .unwrap()
            .resuming
            .is_none()
    );
    h.provider.unavailable.store(false, SeqCst);
    assert_eq!(
        h.http
            .post(format!("{}/v1/identity/resume", h.base))
            .json(&body)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.provider.calls.load(SeqCst), 2);
    assert_eq!(
        resume_request(&h, &client, &grant).await.status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn provider_expiry_caps_both_initial_and_resumed_grants() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let client = ClientIdentity::new();
    h.provider.token_lifetime.store(2, SeqCst);
    let grant = issue(&h, &client, 42, h.room).await;
    assert!(grant.expires_ms - grant.issued_ms <= 2000);
    let response = resume_request(&h, &client, &grant).await;
    assert_eq!(response.status(), StatusCode::OK);
    let fresh = response.json::<ClaimResponse>().await.unwrap().attestation;
    assert!(fresh.expires_ms <= grant.expires_ms);
    let h = harness().await;
    h.provider.token_lifetime.store(0, SeqCst);
    let flow = begin(&h, &client, h.room).await;
    assert_eq!(
        authorize(&h, &flow, "code-42").await,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.provider.calls.load(SeqCst), 0);
    assert!(
        h.service
            .shared
            .inner
            .lock()
            .unwrap()
            .oauth_sessions
            .is_empty()
    );
}

async fn queue_synthetic_offer(
    h: &Harness,
    sender: &ClientIdentity,
    attestation: &AuthorityAttestation,
    recipient: &ClientIdentity,
) {
    let room = attestation.room;
    let scope = SessionScope {
        room: room.room,
        call: room.call,
        generation: room.generation,
        epoch: room.epoch,
        initiator: sender.native.binding().peer,
        responder: recipient.native.binding().peer,
    };
    let (offer, _) = initiate(&sender.native, recipient.native.binding(), scope).unwrap();
    let wire = SignallingMessage::KeyOffer(offer).to_wire().unwrap();
    let recipient = Some(recipient.native.binding().peer);
    let response = h
        .http
        .post(format!("{}/v1/relay/send", h.base))
        .json(&RelaySend {
            attestation: attestation.clone(),
            proof: sender.proof(attestation, 1, recipient, &wire),
            recipient,
            envelope: URL_SAFE_NO_PAD.encode(wire),
        })
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn preparing_attempt_removes_old_mailboxes_without_extending_authorization() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let alice = ClientIdentity::new();
    let bob = ClientIdentity::new();
    let old = issue(&h, &alice, 42, h.room).await;
    let other = issue(&h, &bob, 99, h.room).await;
    queue_synthetic_offer(&h, &alice, &old, &bob).await;
    queue_synthetic_offer(&h, &bob, &other, &alice).await;
    assert_eq!(
        h.service
            .shared
            .inner
            .lock()
            .unwrap()
            .queues
            .values()
            .map(VecDeque::len)
            .sum::<usize>(),
        2
    );
    let request = RevokeRequest {
        attestation: old.clone(),
        proof: alice.proof(&old, 6, None, &[]),
    };
    let response = h
        .http
        .post(format!("{}/v1/identity/prepare", h.base))
        .json(&request)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let fresh = response.json::<ClaimResponse>().await.unwrap().attestation;
    fresh
        .verify(
            h.service.authority_public_key(),
            [9; 32],
            h.room.as_voice_room(),
            now_ms(),
        )
        .unwrap();
    assert_ne!(fresh.nonce, old.nonce);
    assert_eq!(fresh.expires_ms, old.expires_ms);
    assert_eq!(fresh.peer, old.peer);
    assert_eq!(
        h.provider.calls.load(SeqCst),
        2,
        "preparation must not redo provider authorization"
    );
    {
        let inner = h.service.shared.inner.lock().unwrap();
        assert!(
            inner.queues.is_empty(),
            "old sender and recipient controls must be purged"
        );
        assert!(!inner.grants.contains_key(&old.nonce));
        assert_eq!(inner.oauth_sessions.get(&old.peer).unwrap().grant, fresh);
        assert_eq!(inner.grants.get(&other.nonce), Some(&other));
    }
    assert_eq!(
        h.http
            .post(format!("{}/v1/identity/prepare", h.base))
            .json(&request)
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    queue_synthetic_offer(&h, &alice, &fresh, &bob).await;
    let poll = h
        .http
        .post(format!("{}/v1/relay/poll", h.base))
        .json(&RelayPoll {
            attestation: other.clone(),
            proof: bob.proof(&other, 2, None, &[]),
        })
        .send()
        .await
        .unwrap()
        .json::<PollResponse>()
        .await
        .unwrap();
    assert_eq!(poll.deliveries.len(), 1);
    assert_eq!(poll.deliveries[0].sender_attestation, fresh);
}

#[tokio::test]
async fn preparing_attempt_rejects_expiry_foreign_key_and_wrong_proof_action() {
    use std::sync::atomic::Ordering::SeqCst;
    let h = harness().await;
    let client = ClientIdentity::new();
    let stranger = ClientIdentity::new();
    let grant = issue(&h, &client, 42, h.room).await;
    for proof in [
        stranger.proof(&grant, 6, None, &[]),
        client.proof(&grant, 5, None, &[]),
    ] {
        assert_eq!(
            h.http
                .post(format!("{}/v1/identity/prepare", h.base))
                .json(&RevokeRequest {
                    attestation: grant.clone(),
                    proof
                })
                .send()
                .await
                .unwrap()
                .status(),
            StatusCode::UNAUTHORIZED
        );
    }
    let expired = expire_media_grant(&h, &grant);
    assert_eq!(
        h.http
            .post(format!("{}/v1/identity/prepare", h.base))
            .json(&RevokeRequest {
                attestation: expired.clone(),
                proof: client.proof(&expired, 6, None, &[])
            })
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(h.provider.calls.load(SeqCst), 1);
    assert_eq!(
        resume_request(&h, &client, &expired).await.status(),
        StatusCode::OK,
        "expired grants require fresh provider verification through resume, not preparation"
    );
}
