/*
 * Copyright 2011 The IEC61850bean Authors
 *
 * Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except
 * in compliance with the License. You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software distributed under the License
 * is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
 * or implied. See the License for the specific language governing permissions and limitations under
 * the License.
 */
package com.beanit.iec61850bean;

import com.beanit.asn1bean.ber.types.BerOctetString;
import com.beanit.iec61850bean.internal.mms.asn1.Data;
import com.beanit.iec61850bean.internal.mms.asn1.Integer32;
import com.beanit.iec61850bean.internal.mms.asn1.TypeDescription;
import java.util.Arrays;

public final class BdaOctetString extends BasicDataAttribute {

  private final int maxLength;
  private volatile byte[] value;

  public BdaOctetString(
      ObjectReference objectReference,
      Fc fc,
      String sAddr,
      int maxLength,
      boolean dchg,
      boolean dupd) {
    super(objectReference, fc, sAddr, dchg, dupd);
    basicType = BdaType.OCTET_STRING;
    this.maxLength = maxLength;
    setDefault();
  }

  public byte[] getValue() {
    return value;
  }

  public void setValue(byte[] value) {
    if (value == null || value.length > maxLength) {
      throw new IllegalArgumentException(
          "OCTET_STRING value size exceeds maxLength of " + maxLength);
    }
    this.value = value;
  }

  @Override
  public void setValueFrom(BasicDataAttribute bda) {
    setValue(((BdaOctetString) bda).getValue());
  }

  public int getMaxLength() {
    return maxLength;
  }

  @Override
  public void setDefault() {
    value = new byte[0];
  }

  @Override
  public BdaOctetString copy() {
    BdaOctetString copy = new BdaOctetString(objectReference, fc, sAddr, maxLength, dchg, dupd);
    byte[] valueCopy = new byte[value.length];
    System.arraycopy(value, 0, valueCopy, 0, value.length);
    copy.setValue(valueCopy);
    if (mirror == null) {
      copy.mirror = this;
    } else {
      copy.mirror = mirror;
    }
    return copy;
  }

  @Override
  Data getMmsDataObj() {
    Data data = new Data();
    data.setOctetString(new BerOctetString(value));
    return data;
  }

  @Override
  void setValueFromMmsDataObj(Data data) throws ServiceError {
    if (data.getOctetString() == null) {
      throw new ServiceError(ServiceError.TYPE_CONFLICT, "expected type: octet_string");
    }
    try {
      setValue(data.getOctetString().value);
    } catch (IllegalArgumentException e) {
      throw new ServiceError(ServiceError.TYPE_CONFLICT, e.getMessage());
    }
  }

  @Override
  TypeDescription getMmsTypeSpec() {
    TypeDescription typeDescription = new TypeDescription();
    typeDescription.setOctetString(new Integer32(-(long) maxLength));
    return typeDescription;
  }

  @Override
  public String toString() {
    return getReference().toString() + ": " + Arrays.toString(value);
  }
}
