// Alak — Java SDK
// Trust & Decision Intelligence Platform Client

package com.alak;

import com.google.gson.*;
import okhttp3.*;

import java.io.*;
import java.util.*;

public class AlakClient {
    private final String baseUrl;
    private String token;
    private final OkHttpClient client;
    private final Gson gson = new Gson();

    public AlakClient(String baseUrl) {
        this.baseUrl = baseUrl.replaceAll("/$", "");
        this.client = new OkHttpClient.Builder()
            .readTimeout(120, java.util.concurrent.TimeUnit.SECONDS)
            .build();
    }

    public void login(String username, String password) throws IOException {
        String url = baseUrl + "/v1/auth/token?username=" + username + "&password=" + password;
        Request request = new Request.Builder().url(url).post(RequestBody.create("", null)).build();
        try (Response response = client.newCall(request).execute()) {
            JsonObject json = gson.fromJson(response.body().string(), JsonObject.class);
            this.token = json.get("access_token").getAsString();
        }
    }

    public DecisionResult decide(DecisionRequest req) throws IOException {
        String json = gson.toJson(req);
        RequestBody body = RequestBody.create(json, MediaType.get("application/json"));
        Request request = new Request.Builder()
            .url(baseUrl + "/v1/oracle")
            .header("Authorization", "Bearer " + token)
            .post(body)
            .build();

        try (Response response = client.newCall(request).execute()) {
            return gson.fromJson(response.body().string(), DecisionResult.class);
        }
    }

    public ThreatResult scanThreat(String prompt) throws IOException {
        String url = baseUrl + "/v1/threat/analyze?prompt=" + encode(prompt);
        Request request = new Request.Builder()
            .url(url)
            .header("Authorization", "Bearer " + token)
            .post(RequestBody.create("", null))
            .build();

        try (Response response = client.newCall(request).execute()) {
            return gson.fromJson(response.body().string(), ThreatResult.class);
        }
    }

    public JsonObject getAnalytics() throws IOException {
        Request request = new Request.Builder()
            .url(baseUrl + "/v1/analytics")
            .header("Authorization", "Bearer " + token)
            .get()
            .build();
        try (Response response = client.newCall(request).execute()) {
            return gson.fromJson(response.body().string(), JsonObject.class);
        }
    }

    public JsonObject health() throws IOException {
        Request request = new Request.Builder().url(baseUrl + "/health").get().build();
        try (Response response = client.newCall(request).execute()) {
            return gson.fromJson(response.body().string(), JsonObject.class);
        }
    }

    private String encode(String value) {
        try {
            return java.net.URLEncoder.encode(value, "UTF-8");
        } catch (UnsupportedEncodingException e) {
            return value;
        }
    }

    // ---- POJOs ----

    public static class DecisionRequest {
        public final String prompt;
        public final Map<String, String> context;
        public final int min_confidence;

        public DecisionRequest(String prompt, Map<String, String> context, int minConfidence) {
            this.prompt = prompt;
            this.context = context;
            this.min_confidence = minConfidence;
        }
    }

    public static class DecisionResult {
        public String decision_id;
        public String query;
        public String answer;
        public double confidence;
        public String risk;
        public double risk_score;
        public double entropy;
        public double consensus_agreement;
        public ThreatAssessment threat_assessment;
        public long latency_ms;
        public double api_cost_usd;
        public boolean hitl_escalated;
        public List<JsonObject> evidence;
        public boolean cold_start;
    }

    public static class ThreatAssessment {
        public double overall_threat_score;
        public boolean safe;
        public double prompt_injection;
        public double jailbreak;
    }

    public static class ThreatResult extends ThreatAssessment {}
}
