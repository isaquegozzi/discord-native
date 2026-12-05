// Independent synthetic fixture; no real READY recordings.
use serde_json::json;
pub fn large_ready(resume: &str) -> String {
    let guilds:Vec<_>=(0..80u64).map(|i|json!({
        "id":(100000000000000000+i).to_string(),"name":null,"unavailable":null,
        "properties":{"name":format!("Synthetic guild {i}"),"channels":[
            {"id":(200000000000000000+i*10).to_string(),"name":null,"type":0,"position":null,"parent_id":null,"topic":null},
            {"id":(200000000000000001+i*10).to_string(),"name":"general","type":null,"position":"unexpected","parent_id":{}},
            {"id":false,"name":"skip invalid resource"},null]},
        "members":[],"unknown_navigation_payload":"x".repeat(150000)
    })).collect();
    json!({"op":0,"s":1,"t":"READY","d":{"v":10,"user":{"id":"999999999999999999","username":"Synthetic"},
        "guilds":guilds,"private_channels":[{"id":"999999999999999990","type":1,"recipients":[{"id":"999999999999999991","username":"Peer","global_name":"Peer display"}],"position":null,"parent_id":null},
            {"id":"999999999999999992","type":1,"name":null,"recipients":null},null],
        "session_id":"synthetic-post-qr-session","resume_gateway_url":resume}}).to_string()
}
