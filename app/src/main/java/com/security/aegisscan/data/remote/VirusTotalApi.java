package com.security.aegisscan.data.remote;

import com.security.aegisscan.data.model.VirusTotalResponse;

import retrofit2.Call;
import retrofit2.http.GET;
import retrofit2.http.Header;
import retrofit2.http.Path;

/**
 * Retrofit interface untuk VirusTotal API v3 (Free Tier).
 */
public interface VirusTotalApi {

    @GET("api/v3/files/{hash}")
    Call<VirusTotalResponse> getFileReport(
            @Path("hash") String hash,
            @Header("x-apikey") String apiKey
    );
}
