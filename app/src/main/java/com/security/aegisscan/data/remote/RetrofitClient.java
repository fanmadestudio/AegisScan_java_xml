package com.security.aegisscan.data.remote;

import androidx.annotation.NonNull;

import java.util.concurrent.TimeUnit;

import okhttp3.OkHttpClient;
import okhttp3.logging.HttpLoggingInterceptor;
import retrofit2.Retrofit;
import retrofit2.converter.gson.GsonConverterFactory;

/**
 * Singleton Retrofit client untuk VirusTotal API v3 dengan header x-apikey disensor di log.
 */
public final class RetrofitClient {

    private static final String BASE_URL = "https://www.virustotal.com/";
    private static volatile VirusTotalApi instance;

    private RetrofitClient() {
    }

    @NonNull
    public static VirusTotalApi getVirusTotalApi() {
        if (instance == null) {
            synchronized (RetrofitClient.class) {
                if (instance == null) {
                    HttpLoggingInterceptor logging = new HttpLoggingInterceptor();
                    logging.setLevel(HttpLoggingInterceptor.Level.BASIC);
                    logging.redactHeader("x-apikey");

                    OkHttpClient client = new OkHttpClient.Builder()
                            .addInterceptor(logging)
                            .connectTimeout(20, TimeUnit.SECONDS)
                            .readTimeout(30, TimeUnit.SECONDS)
                            .build();

                    Retrofit retrofit = new Retrofit.Builder()
                            .baseUrl(BASE_URL)
                            .client(client)
                            .addConverterFactory(GsonConverterFactory.create())
                            .build();

                    instance = retrofit.create(VirusTotalApi.class);
                }
            }
        }
        return instance;
    }
}
