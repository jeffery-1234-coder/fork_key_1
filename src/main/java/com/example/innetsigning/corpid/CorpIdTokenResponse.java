package com.example.innetsigning.corpid;

public record CorpIdTokenResponse(String txID, String code, String msg, TokenContent content) {

    public record TokenContent(
        String cAccessToken,
        String tokenType,
        Long issueAt,
        Long expiresIn,
        String cOpenID,
        String cScope,
        Integer corpCount,
        CorpInfo corpInfo
    ) {
    }

    public record CorpInfo(
        String userRole,
        String userPrivilege,
        String eServiceRole,
        String ubi,
        String corpNameEN,
        String corpNameCH,
        Long corpLstUpdTs,
        String orgCorpUbi,
        String orgCorpNameEN,
        String orgCorpNameCH,
        Boolean isSyncPending
    ) {
    }
}
