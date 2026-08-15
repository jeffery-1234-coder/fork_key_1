package com.example.innetsigning.corpid;

/** A getKey response was received, but its CEK could not be made usable locally. */
public class CekAcquisitionException extends RuntimeException {

    private final CorpIdKeyResponse response;

    public CekAcquisitionException(CorpIdKeyResponse response, RuntimeException cause) {
        super(cause.getMessage(), cause);
        this.response = response;
    }

    public CorpIdKeyResponse response() {
        return response;
    }
}
