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

import static java.nio.charset.StandardCharsets.UTF_8;

import com.beanit.asn1bean.ber.ReverseByteArrayOutputStream;
import com.beanit.asn1bean.ber.types.BerBitString;
import com.beanit.asn1bean.ber.types.BerInteger;
import com.beanit.asn1bean.ber.types.BerNull;
import com.beanit.asn1bean.ber.types.BerOctetString;
import com.beanit.asn1bean.ber.types.string.BerVisibleString;
import com.beanit.iec61850bean.internal.BerBoolean;
import com.beanit.iec61850bean.internal.NamedThreadFactory;
import com.beanit.iec61850bean.internal.mms.asn1.AccessResult;
import com.beanit.iec61850bean.internal.mms.asn1.ConfirmedErrorPDU;
import com.beanit.iec61850bean.internal.mms.asn1.ConfirmedRequestPDU;
import com.beanit.iec61850bean.internal.mms.asn1.ConfirmedResponsePDU;
import com.beanit.iec61850bean.internal.mms.asn1.ConfirmedServiceRequest;
import com.beanit.iec61850bean.internal.mms.asn1.ConfirmedServiceResponse;
import com.beanit.iec61850bean.internal.mms.asn1.Data;
import com.beanit.iec61850bean.internal.mms.asn1.DataAccessError;
import com.beanit.iec61850bean.internal.mms.asn1.DefineNamedVariableListRequest;
import com.beanit.iec61850bean.internal.mms.asn1.DefineNamedVariableListResponse;
import com.beanit.iec61850bean.internal.mms.asn1.DeleteNamedVariableListRequest;
import com.beanit.iec61850bean.internal.mms.asn1.DeleteNamedVariableListResponse;
import com.beanit.iec61850bean.internal.mms.asn1.GetNameListRequest;
import com.beanit.iec61850bean.internal.mms.asn1.GetNameListResponse;
import com.beanit.iec61850bean.internal.mms.asn1.GetNameListResponse.ListOfIdentifier;
import com.beanit.iec61850bean.internal.mms.asn1.GetNamedVariableListAttributesResponse;
import com.beanit.iec61850bean.internal.mms.asn1.GetVariableAccessAttributesRequest;
import com.beanit.iec61850bean.internal.mms.asn1.GetVariableAccessAttributesResponse;
import com.beanit.iec61850bean.internal.mms.asn1.Identifier;
import com.beanit.iec61850bean.internal.mms.asn1.InformationReport;
import com.beanit.iec61850bean.internal.mms.asn1.InitiateRequestPDU;
import com.beanit.iec61850bean.internal.mms.asn1.InitiateResponsePDU;
import com.beanit.iec61850bean.internal.mms.asn1.Integer16;
import com.beanit.iec61850bean.internal.mms.asn1.Integer32;
import com.beanit.iec61850bean.internal.mms.asn1.Integer8;
import com.beanit.iec61850bean.internal.mms.asn1.MMSpdu;
import com.beanit.iec61850bean.internal.mms.asn1.ObjectName;
import com.beanit.iec61850bean.internal.mms.asn1.ObjectName.DomainSpecific;
import com.beanit.iec61850bean.internal.mms.asn1.ParameterSupportOptions;
import com.beanit.iec61850bean.internal.mms.asn1.ReadRequest;
import com.beanit.iec61850bean.internal.mms.asn1.ReadResponse;
import com.beanit.iec61850bean.internal.mms.asn1.ReadResponse.ListOfAccessResult;
import com.beanit.iec61850bean.internal.mms.asn1.ServiceError.ErrorClass;
import com.beanit.iec61850bean.internal.mms.asn1.ServiceSupportOptions;
import com.beanit.iec61850bean.internal.mms.asn1.TypeDescription;
import com.beanit.iec61850bean.internal.mms.asn1.TypeDescription.Structure;
import com.beanit.iec61850bean.internal.mms.asn1.TypeDescription.Structure.Components;
import com.beanit.iec61850bean.internal.mms.asn1.TypeSpecification;
import com.beanit.iec61850bean.internal.mms.asn1.UnconfirmedPDU;
import com.beanit.iec61850bean.internal.mms.asn1.UnconfirmedService;
import com.beanit.iec61850bean.internal.mms.asn1.Unsigned32;
import com.beanit.iec61850bean.internal.mms.asn1.VariableAccessSpecification;
import com.beanit.iec61850bean.internal.mms.asn1.VariableDefs;
import com.beanit.iec61850bean.internal.mms.asn1.WriteRequest;
import com.beanit.iec61850bean.internal.mms.asn1.WriteResponse;
import com.beanit.josistack.AcseAssociation;
import com.beanit.josistack.ByteBufferInputStream;
import com.beanit.josistack.DecodingException;
import java.io.ByteArrayInputStream;
import java.io.EOFException;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.nio.ByteBuffer;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.HashMap;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.ListIterator;
import java.util.Map;
import java.util.Timer;
import java.util.TimerTask;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

final class ServerAssociation {

  private static final Logger logger = LoggerFactory.getLogger(ServerAssociation.class);

  private static final WriteResponse.CHOICE writeSuccess = new WriteResponse.CHOICE();
  private static final int MAX_BUFFERED_REPORTS = 1000;
  private static String[] mmsFcs = {
    "MX", "ST", "CO", "CF", "DC", "SP", "SG", "RP", "LG", "BR", "GO", "GS", "SV", "SE", "EX", "SR",
    "OR", "BL"
  };

  static {
    writeSuccess.setSuccess(new BerNull());
  }

  final ServerModel serverModel;
  private final ServerSap serverSap;
  private final ReverseByteArrayOutputStream reverseOStream =
      new ReverseByteArrayOutputStream(500, true);
  ScheduledExecutorService executor = null;
  HashMap<String, DataSet> nonPersistentDataSets = new HashMap<>();
  List<FcModelNode> selects = new ArrayList<>();
  private final List<PendingCommandTermination> pendingCommandTerminations = new ArrayList<>();
  List<Urcb> rsvdURCBs = new ArrayList<>();
  private AcseAssociation acseAssociation = null;
  private int negotiatedMaxPduSize;
  private ByteBuffer pduBuffer;
  private boolean insertRef;
  private String continueAfter;

  public ServerAssociation(ServerSap serverSap) {
    this.serverSap = serverSap;
    serverModel = serverSap.serverModel;
    executor =
        Executors.newScheduledThreadPool(
            2, new NamedThreadFactory("iec61850bean-server-connection"));
  }

  private static void insertMmsRef(ModelNode node, List<String> mmsRefs, String parentRef) {
    String ref = parentRef + '$' + node.getName();
    mmsRefs.add(ref);
    if (!(node instanceof Array)) {
      for (ModelNode childNode : node) {
        insertMmsRef(childNode, mmsRefs, ref);
      }
    }
  }

  private static String convertToDataSetReference(ObjectName mmsObjectName) {
    if (mmsObjectName == null) {
      return null;
    }
    if (mmsObjectName.getDomainSpecific() != null) {
      return mmsObjectName.getDomainSpecific().getDomainID().toString()
          + "/"
          + mmsObjectName.getDomainSpecific().getItemID().toString().replace('$', '.');
    } else if (mmsObjectName.getAaSpecific() != null) {
      // format is "@DataSetName"
      return mmsObjectName.getAaSpecific().toString();
    }
    return null;
  }

  private static BrcbState getBrcbState(Brcb brcb) {
    synchronized (brcb) {
      if (brcb.serverState == null) {
        brcb.serverState = new BrcbState(brcb);
      }
      return (BrcbState) brcb.serverState;
    }
  }

  private static byte[] encodeEntryId(long entryId) {
    byte[] bytes = new byte[8];
    long value = entryId;
    for (int i = 7; i >= 0; i--) {
      bytes[i] = (byte) (value & 0xff);
      value >>>= 8;
    }
    return bytes;
  }

  private static long decodeEntryId(byte[] value) {
    if (value == null) {
      return 0;
    }
    long entryId = 0;
    int length = Math.min(8, value.length);
    for (int i = 0; i < length; i++) {
      entryId = (entryId << 8) | (value[i] & 0xff);
    }
    return entryId;
  }

  public void handleNewAssociation(AcseAssociation acseAssociation, ByteBuffer associationRequest) {

    this.acseAssociation = acseAssociation;

    try {
      associate(acseAssociation, associationRequest);
    } catch (IOException e) {
      logger.warn("Error during association build up", e);
      return;
    }

    handleConnection();
  }

  private void associate(AcseAssociation acseAssociation, ByteBuffer associationRequest)
      throws IOException {

    MMSpdu mmsPdu = new MMSpdu();

    mmsPdu.decode(new ByteBufferInputStream(associationRequest), null);

    MMSpdu initiateResponseMmsPdu = constructAssociationResponsePdu(mmsPdu.getInitiateRequestPDU());

    initiateResponseMmsPdu.encode(reverseOStream);

    acseAssociation.accept(reverseOStream.getByteBuffer());
  }

  private MMSpdu constructAssociationResponsePdu(InitiateRequestPDU associationRequestMMSpdu) {

    negotiatedMaxPduSize = serverSap.getMaxMmsPduSize();

    if (associationRequestMMSpdu.getLocalDetailCalling() != null) {
      int proposedMaxMmsPduSize = associationRequestMMSpdu.getLocalDetailCalling().intValue();
      if (negotiatedMaxPduSize > proposedMaxMmsPduSize
          && proposedMaxMmsPduSize >= ServerSap.MINIMUM_MMS_PDU_SIZE) {
        negotiatedMaxPduSize = proposedMaxMmsPduSize;
      }
    }

    int negotiatedMaxServOutstandingCalling = serverSap.getProposedMaxServOutstandingCalling();
    int proposedMaxServOutstandingCalling =
        associationRequestMMSpdu.getProposedMaxServOutstandingCalling().intValue();

    if (negotiatedMaxServOutstandingCalling > proposedMaxServOutstandingCalling
        && proposedMaxServOutstandingCalling > 0) {
      negotiatedMaxServOutstandingCalling = proposedMaxServOutstandingCalling;
    }

    int negotiatedMaxServOutstandingCalled = serverSap.getProposedMaxServOutstandingCalled();
    int proposedMaxServOutstandingCalled =
        associationRequestMMSpdu.getProposedMaxServOutstandingCalled().intValue();

    if (negotiatedMaxServOutstandingCalled > proposedMaxServOutstandingCalled
        && proposedMaxServOutstandingCalled > 0) {
      negotiatedMaxServOutstandingCalled = proposedMaxServOutstandingCalled;
    }

    int negotiatedDataStructureNestingLevel = serverSap.getProposedDataStructureNestingLevel();

    if (associationRequestMMSpdu.getProposedDataStructureNestingLevel() != null) {
      int proposedDataStructureNestingLevel =
          associationRequestMMSpdu.getProposedDataStructureNestingLevel().intValue();
      if (negotiatedDataStructureNestingLevel > proposedDataStructureNestingLevel) {
        negotiatedDataStructureNestingLevel = proposedDataStructureNestingLevel;
      }
    }

    pduBuffer = ByteBuffer.allocate(negotiatedMaxPduSize + 500);

    byte[] negotiatedParameterCbbBitString = serverSap.cbbBitString;

    byte[] servicesSupportedCalledBitString = serverSap.servicesSupportedCalled;

    InitiateResponsePDU.InitResponseDetail initRespDetail =
        new InitiateResponsePDU.InitResponseDetail();
    initRespDetail.setNegotiatedVersionNumber(new Integer16(1));
    initRespDetail.setNegotiatedParameterCBB(
        new ParameterSupportOptions(
            negotiatedParameterCbbBitString, negotiatedParameterCbbBitString.length * 8 - 5));
    initRespDetail.setServicesSupportedCalled(
        new ServiceSupportOptions(
            servicesSupportedCalledBitString, servicesSupportedCalledBitString.length * 8 - 3));

    InitiateResponsePDU initRespPdu = new InitiateResponsePDU();
    initRespPdu.setLocalDetailCalled(new Integer32(negotiatedMaxPduSize));
    initRespPdu.setNegotiatedMaxServOutstandingCalling(
        new Integer16(negotiatedMaxServOutstandingCalling));
    initRespPdu.setNegotiatedMaxServOutstandingCalled(
        new Integer16(negotiatedMaxServOutstandingCalled));
    initRespPdu.setNegotiatedDataStructureNestingLevel(
        new Integer8(negotiatedDataStructureNestingLevel));
    initRespPdu.setInitResponseDetail(initRespDetail);

    MMSpdu initiateResponseMMSpdu = new MMSpdu();
    initiateResponseMMSpdu.setInitiateResponsePDU(initRespPdu);

    return initiateResponseMMSpdu;
  }

  private void handleConnection() {

    while (true) {

      MMSpdu mmsRequestPdu = listenForMmsRequest(acseAssociation);
      if (mmsRequestPdu == null) {
        return;
      }

      pendingCommandTerminations.clear();

      ConfirmedRequestPDU confirmedRequestPdu = mmsRequestPdu.getConfirmedRequestPDU();
      // Do not have to check whether confirmedRequestPdu is null because that was already done by
      // listenForMmsRequest()

      if (confirmedRequestPdu.getInvokeID() == null) {
        // cannot respond with ServiceError because no InvokeID was received
        logger.warn("Got unexpected MMS PDU or no invokeID");
        continue;
      }
      int invokeId = confirmedRequestPdu.getInvokeID().intValue();

      try {
        if (confirmedRequestPdu.getService() == null) {
          throw new ServiceError(
              ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
              "Got an invalid MMS packet: confirmedServiceRequest empty");
        }

        ConfirmedServiceRequest confirmedServiceRequest = confirmedRequestPdu.getService();

        ConfirmedServiceResponse confirmedServiceResponse = new ConfirmedServiceResponse();

        if (confirmedServiceRequest.getGetNameList() != null) {

          GetNameListRequest getNameListRequest = confirmedServiceRequest.getGetNameList();
          GetNameListResponse response = null;

          if (getNameListRequest.getObjectClass() == null
              || getNameListRequest.getObjectClass().getBasicObjectClass() == null) {
            throw new ServiceError(
                ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
                "Got an invalid MMS packet: ObjectClass was not selected in GetNameList request");
          }
          if (getNameListRequest.getObjectScope() == null) {
            throw new ServiceError(
                ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
                "Got an invalid MMS packet: ObjectScope was not selected in GetNameList request");
          }

          long basicObjectClass =
              getNameListRequest.getObjectClass().getBasicObjectClass().longValue();
          if (basicObjectClass == 9) {
            logger.debug("Got a GetServerDirectory (MMS GetNameList[DOMAIN]) request");
            response = handleGetServerDirectoryRequest();
          } else if (basicObjectClass == 0) {
            logger.debug("Got a Get{LD|LN}Directory (MMS GetNameList[NAMED_VARIABLE]) request");
            response = handleGetDirectoryRequest(getNameListRequest);
          } else if (basicObjectClass == 2) {
            logger.debug(
                "Got a GetLogicalNodeDirectory[DataSet] (MMS GetNameList[NAMED_VARIABLE_LIST]) request");
            response = handleGetDataSetNamesRequest(getNameListRequest);
          } else {
            throw new ServiceError(
                ServiceError.FAILED_DUE_TO_SERVER_CONSTRAINT,
                "Unable to handle Get directory request for basic object class: "
                    + basicObjectClass);
          }
          // else if (basicObjectClass == 8) {
          // logger.debug("Got a GetLogicalNodeDirectory[Log] (MMS GetNameList[JOURNAL]) request");
          // response =
          // handleGetNameListJournalRequest(getNameListRequest);
          // }

          confirmedServiceResponse.setGetNameList(response);

        } else if (confirmedServiceRequest.getGetVariableAccessAttributes() != null) {
          logger.debug(
              "Got a GetDataDirectory/GetDataDefinition (MMS GetVariableAccessAttributes) request");
          GetVariableAccessAttributesResponse response =
              handleGetVariableAccessAttributesRequest(
                  confirmedServiceRequest.getGetVariableAccessAttributes());

          confirmedServiceResponse.setGetVariableAccessAttributes(response);

        } else if (confirmedServiceRequest.getRead() != null) {
          // GetDataValues, GetDataSetValues, GetBRCBValues and GetURCBValues map to this
          ReadResponse response = handleGetDataValuesRequest(confirmedServiceRequest.getRead());

          confirmedServiceResponse.setRead(response);
        } else if (confirmedServiceRequest.getWrite() != null) {
          logger.debug("Got a Write request");

          WriteResponse response = handleSetDataValuesRequest(confirmedServiceRequest.getWrite());

          confirmedServiceResponse.setWrite(response);

        }
        // for Data Sets
        else if (confirmedServiceRequest.getDefineNamedVariableList() != null) {
          logger.debug("Got a CreateDataSet request");

          DefineNamedVariableListResponse response =
              handleCreateDataSetRequest(confirmedServiceRequest.getDefineNamedVariableList());

          confirmedServiceResponse.setDefineNamedVariableList(response);
        } else if (confirmedServiceRequest.getGetNamedVariableListAttributes() != null) {
          logger.debug("Got a GetDataSetDirectory request");
          GetNamedVariableListAttributesResponse response =
              handleGetDataSetDirectoryRequest(
                  confirmedServiceRequest.getGetNamedVariableListAttributes());

          confirmedServiceResponse.setGetNamedVariableListAttributes(response);

        } else if (confirmedServiceRequest.getDeleteNamedVariableList() != null) {
          logger.debug("Got a DeleteDataSet request");
          DeleteNamedVariableListResponse response =
              handleDeleteDataSetRequest(confirmedServiceRequest.getDeleteNamedVariableList());

          confirmedServiceResponse.setDeleteNamedVariableList(response);
        } else {
          throw new ServiceError(
              ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
              "invalid MMS packet: unknown request type.");
        }

        ConfirmedResponsePDU confirmedResponsePdu = new ConfirmedResponsePDU();
        confirmedResponsePdu.setInvokeID(confirmedRequestPdu.getInvokeID());
        confirmedResponsePdu.setService(confirmedServiceResponse);

        MMSpdu mmsResponsePdu = new MMSpdu();
        mmsResponsePdu.setConfirmedResponsePDU(confirmedResponsePdu);

        if (!sendAnMmsPdu(mmsResponsePdu)) {
          return;
        }
        flushPendingCommandTerminations();
      } catch (ServiceError e) {
        logger.warn(e.getMessage());
        if (!sendAnMmsPdu(createServiceErrorResponse(e, invokeId))) {
          return;
        }
      }
    }
  }

  void cleanUpConnection() {
    synchronized (serverModel) {
      for (FcModelNode selectedCdo : selects) {
        selectedCdo.deselect();
      }
      for (Urcb rsvdUrcb : rsvdURCBs) {
        synchronized (rsvdUrcb) {
          if (rsvdUrcb.enabled) {
            rsvdUrcb.disable();
          }
          rsvdUrcb.reserved = null;
          rsvdUrcb.getResv().setValue(false);
        }
      }
      for (Brcb brcb : serverModel.getBrcbs()) {
        BrcbState state = (BrcbState) brcb.serverState;
        if (state != null) {
          state.detach(this);
        }
      }
    }
  }

  boolean sendAnMmsPdu(MMSpdu mmsResponsePdu) {

    synchronized (reverseOStream) {
      reverseOStream.reset();
      try {
        mmsResponsePdu.encode(reverseOStream);
      } catch (IOException e1) {
        logger.error("IOException while encoding MMS PDU. Closing association.", e1);
        return false;
      }
      try {
        acseAssociation.send(reverseOStream.getByteBuffer());
      } catch (IOException e) {
        logger.warn("IOException while sending MMS PDU. Closing association.", e);
        return false;
      }
    }
    return true;
  }

  private MMSpdu listenForMmsRequest(AcseAssociation acseAssociation) {

    while (true) {
      MMSpdu mmsRequestPdu;
      byte[] buffer;
      pduBuffer.clear();
      try {
        buffer = acseAssociation.receive(pduBuffer);
      } catch (EOFException e) {
        logger.debug("Connection was closed by client.");
        return null;
      } catch (SocketTimeoutException e) {
        logger.warn(
            "Message fragment timeout occured while receiving request. Closing association.", e);
        return null;
      } catch (IOException e) {
        logger.warn(
            "IOException at lower layers while listening for incoming request. Closing association.",
            e);
        return null;
      } catch (DecodingException e) {
        logger.error("Error decoding request at OSI layers.", e);
        continue;
      } catch (TimeoutException e) {
        logger.error(
            "Illegal state: message timeout while receiving request though this timeout should 0 and never be thrown",
            e);
        return null;
      }
      mmsRequestPdu = new MMSpdu();

      try {
        mmsRequestPdu.decode(new ByteArrayInputStream(buffer), null);
      } catch (IOException e) {
        logger.warn("IOException decoding received MMS request PDU.", e);
        continue;
      }

      if (mmsRequestPdu.getConfirmedRequestPDU() == null) {
        if (mmsRequestPdu.getConcludeRequestPDU() != null) {
          logger.debug("Got Conclude request, will close connection");
          return null;
        } else {
          logger.warn("Got unexpected MMS PDU, will ignore it");
          continue;
        }
      }

      return mmsRequestPdu;
    }
  }

  private MMSpdu createServiceErrorResponse(ServiceError e, int invokeId) {

    ErrorClass errClass = new ErrorClass();

    switch (e.getErrorCode()) {
      case ServiceError.NO_ERROR:
        break;
      case ServiceError.INSTANCE_NOT_AVAILABLE:
        errClass.setAccess(new BerInteger(e.getErrorCode()));
        break;
      case ServiceError.INSTANCE_IN_USE:
        errClass.setDefinition(new BerInteger(e.getErrorCode()));
        break;
      case ServiceError.ACCESS_VIOLATION:
        errClass.setAccess(new BerInteger(e.getErrorCode()));
        break;
      case ServiceError.ACCESS_NOT_ALLOWED_IN_CURRENT_STATE:
        errClass.setOthers(new BerInteger(e.getErrorCode()));
        break;
      case ServiceError.INSTANCE_LOCKED_BY_OTHER_CLIENT:
        errClass.setFile(new BerInteger(2));
        break;
      case ServiceError.TYPE_CONFLICT:
        errClass.setFile(new BerInteger(4));
        break;
      default:
        errClass.setOthers(new BerInteger(e.getErrorCode()));
    }
    com.beanit.iec61850bean.internal.mms.asn1.ServiceError asn1ServiceError;

    asn1ServiceError = new com.beanit.iec61850bean.internal.mms.asn1.ServiceError();
    asn1ServiceError.setErrorClass(errClass);
    asn1ServiceError.setAdditionalDescription(new BerVisibleString(e.getMessage()));

    ConfirmedErrorPDU confirmedErrorPDU = new ConfirmedErrorPDU();
    confirmedErrorPDU.setInvokeID(new Unsigned32(invokeId));
    confirmedErrorPDU.setServiceError(asn1ServiceError);

    MMSpdu mmsPdu = new MMSpdu();
    mmsPdu.setConfirmedErrorPDU(confirmedErrorPDU);

    return mmsPdu;
  }

  private GetNameListResponse handleGetServerDirectoryRequest() throws ServiceError {

    ListOfIdentifier listOfIdentifier = new ListOfIdentifier();
    List<Identifier> identifiers = listOfIdentifier.getIdentifier();

    for (ModelNode ld : serverModel) {
      identifiers.add(new Identifier(ld.getName().getBytes(UTF_8)));
    }

    GetNameListResponse getNameListResponse = new GetNameListResponse();
    getNameListResponse.setListOfIdentifier(listOfIdentifier);
    getNameListResponse.setMoreFollows(new BerBoolean(false));

    return getNameListResponse;
  }

  private GetNameListResponse handleGetDirectoryRequest(GetNameListRequest getNameListRequest)
      throws ServiceError {

    // the ObjectScope can be vmdSpecific,domainSpecific, or aaSpecific. vmdSpecific and aaSpecific
    // are not part of
    // 61850-8-1 but are used by some IEC 61850 clients anyways. This stack will return an empty
    // list on vmdSpecific
    // and aaSpecific requests.
    if (getNameListRequest.getObjectScope().getAaSpecific() != null
        || getNameListRequest.getObjectScope().getVmdSpecific() != null) {
      ListOfIdentifier listOfIden = new ListOfIdentifier();
      listOfIden.getIdentifier();
      GetNameListResponse getNameListResponse = new GetNameListResponse();
      getNameListResponse.setListOfIdentifier(listOfIden);
      getNameListResponse.setMoreFollows(new BerBoolean(false));
      return getNameListResponse;
    }

    if (getNameListRequest.getObjectScope().getDomainSpecific() == null) {
      throw new ServiceError(
          ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
          "Got an invalid MMS packet: neither domain specific, vmd specific nor aa specific was selected");
    }

    String mmsDomainId = getNameListRequest.getObjectScope().getDomainSpecific().toString();

    ModelNode logicalDeviceMn = serverModel.getChild(mmsDomainId);

    if (logicalDeviceMn == null) {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INAPPROPRIATE,
          "Got an invalid MMS request: given Domain name in GetNameList request is not a Logical Device name");
    }

    LogicalDevice logicalDevice = (LogicalDevice) logicalDeviceMn;

    insertRef = true;

    if (getNameListRequest.getContinueAfter() != null) {
      continueAfter = getNameListRequest.getContinueAfter().toString();
      insertRef = false;
    }

    List<String> mmsReferences = new ArrayList<>();

    for (ModelNode logicalNodeMn : logicalDevice) {
      LogicalNode logicalNode = (LogicalNode) logicalNodeMn;
      mmsReferences.add(logicalNode.getName());

      for (String mmsFC : mmsFcs) {
        Fc fc = Fc.fromString(mmsFC);
        if (fc != null) {

          List<FcDataObject> fcDataObjects = logicalNode.getChildren(fc);
          if (fcDataObjects != null) {
            mmsReferences.add(logicalNode.getName() + "$" + mmsFC);
            for (FcDataObject dataObject : fcDataObjects) {
              insertMmsRef(dataObject, mmsReferences, logicalNode.getName() + "$" + mmsFC);
            }
          }
        }
      }
    }

    ListOfIdentifier listOfIden = new ListOfIdentifier();
    List<Identifier> identifiers = listOfIden.getIdentifier();

    int identifierSize = 0;
    boolean moreFollows = false;
    for (String mmsReference : mmsReferences) {
      if (insertRef == true) {
        if (identifierSize > negotiatedMaxPduSize - 200) {
          moreFollows = true;
          logger.debug(" ->maxMMSPduSize of " + negotiatedMaxPduSize + " Bytes reached");
          break;
        }

        Identifier identifier;

        identifier = new Identifier(mmsReference.getBytes(UTF_8));

        identifiers.add(identifier);
        identifierSize += mmsReference.length() + 2;
      } else {
        if (mmsReference.equals(continueAfter)) {
          insertRef = true;
        }
      }
    }

    GetNameListResponse getNameListResponse = new GetNameListResponse();
    getNameListResponse.setListOfIdentifier(listOfIden);
    getNameListResponse.setMoreFollows(new BerBoolean(moreFollows));

    return getNameListResponse;
  }

  /**
   * GetVariableAccessAttributes (GetDataDefinition/GetDataDirectory) can be called with different
   * kinds of references. Examples: 1. DGEN1 2. DGEN1$CF 3. DGEN1$CF$GnBlk
   */
  private GetVariableAccessAttributesResponse handleGetVariableAccessAttributesRequest(
      GetVariableAccessAttributesRequest getVariableAccessAttributesRequest) throws ServiceError {
    if (getVariableAccessAttributesRequest.getName() == null) {
      throw new ServiceError(
          ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
          "Got an invalid MMS packet: name is not selected in GetVariableAccessAttributesRequest");
    }

    DomainSpecific domainSpecific =
        getVariableAccessAttributesRequest.getName().getDomainSpecific();

    if (domainSpecific == null) {
      throw new ServiceError(
          ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
          "Got an invalid MMS packet: Domain specific is not selected in GetVariableAccessAttributesRequest");
    }

    ModelNode modelNode = serverModel.getChild(domainSpecific.getDomainID().toString());

    if (modelNode == null) {
      throw new ServiceError(
          ServiceError.INSTANCE_NOT_AVAILABLE,
          "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
              + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
              + " and ItemID "
              + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
              + " was found.");
    }

    String itemIdString = domainSpecific.getItemID().toString();

    int index1 = itemIdString.indexOf('$');

    LogicalNode logicalNode = null;

    if (index1 != -1) {
      logicalNode = (LogicalNode) modelNode.getChild(itemIdString.substring(0, index1));
      if (logicalNode == null) {
        throw new ServiceError(
            ServiceError.INSTANCE_NOT_AVAILABLE,
            "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
                + " and ItemID "
                + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                + " was found.");
      }
      int index2 = itemIdString.indexOf('$', index1 + 2);
      if (index2 != -1) {
        Fc fc = Fc.fromString(itemIdString.substring(index1 + 1, index2));
        if (fc == null) {
          throw new ServiceError(
              ServiceError.INSTANCE_NOT_AVAILABLE,
              "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                  + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
                  + " and ItemID "
                  + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                  + " was found.");
        }
        index1 = itemIdString.indexOf('$', index2 + 2);
        ModelNode subNode;
        if (index1 == -1) {
          subNode = logicalNode.getChild(itemIdString.substring(index2 + 1), fc);
          if (subNode == null) {
            throw new ServiceError(
                ServiceError.INSTANCE_NOT_AVAILABLE,
                "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                    + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
                    + " and ItemID "
                    + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                    + " was found.");
          }
        } else {
          subNode = logicalNode.getChild(itemIdString.substring(index2 + 1, index1), fc);
          if (subNode == null) {
            throw new ServiceError(
                ServiceError.INSTANCE_NOT_AVAILABLE,
                "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                    + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
                    + " and ItemID "
                    + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                    + " was found.");
          }
          index2 = itemIdString.indexOf('$', index1 + 2);
          while (index2 != -1) {
            subNode = subNode.getChild(itemIdString.substring(index1 + 1, index2));
            if (subNode == null) {
              throw new ServiceError(
                  ServiceError.INSTANCE_NOT_AVAILABLE,
                  "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                      + getVariableAccessAttributesRequest
                          .getName()
                          .getDomainSpecific()
                          .getDomainID()
                      + " and ItemID "
                      + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                      + " was found.");
            }
            index1 = index2;
            index2 = itemIdString.indexOf('$', index1 + 2);
          }
          subNode = subNode.getChild(itemIdString.substring(index1 + 1));
          if (subNode == null) {
            throw new ServiceError(
                ServiceError.INSTANCE_NOT_AVAILABLE,
                "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                    + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
                    + " and ItemID "
                    + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                    + " was found.");
          }
        }

        GetVariableAccessAttributesResponse getVariableAccessAttributesResponse =
            new GetVariableAccessAttributesResponse();
        getVariableAccessAttributesResponse.setMmsDeletable(new BerBoolean(false));
        getVariableAccessAttributesResponse.setTypeDescription(subNode.getMmsTypeSpec());

        return getVariableAccessAttributesResponse;
      } else {
        Fc fc = Fc.fromString(itemIdString.substring(index1 + 1));

        if (fc == null) {
          throw new ServiceError(
              ServiceError.INSTANCE_NOT_AVAILABLE,
              "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                  + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
                  + " and ItemID "
                  + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                  + " was found.");
        }

        List<FcDataObject> fcDataObjects = logicalNode.getChildren(fc);

        if (fcDataObjects == null || fcDataObjects.size() == 0) {
          throw new ServiceError(
              ServiceError.INSTANCE_NOT_AVAILABLE,
              "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
                  + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
                  + " and ItemID "
                  + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
                  + " was found.");
        }

        Components comp = new Components();
        List<TypeDescription.Structure.Components.SEQUENCE> doStructComponents = comp.getSEQUENCE();
        for (ModelNode child : fcDataObjects) {
          TypeSpecification typeSpecification = new TypeSpecification();
          typeSpecification.setTypeDescription(child.getMmsTypeSpec());

          TypeDescription.Structure.Components.SEQUENCE structComponent =
              new TypeDescription.Structure.Components.SEQUENCE();
          structComponent.setComponentName(new Identifier(child.getName().getBytes(UTF_8)));
          structComponent.setComponentType(typeSpecification);
          doStructComponents.add(structComponent);
        }

        Structure struct = new Structure();
        struct.setComponents(comp);

        TypeDescription typeDescription = new TypeDescription();
        typeDescription.setStructure(struct);

        GetVariableAccessAttributesResponse getVariableAccessAttributesResponse =
            new GetVariableAccessAttributesResponse();
        getVariableAccessAttributesResponse.setMmsDeletable(new BerBoolean(false));
        getVariableAccessAttributesResponse.setTypeDescription(typeDescription);

        return getVariableAccessAttributesResponse;
      }
    }

    logicalNode = (LogicalNode) modelNode.getChild(itemIdString);
    if (logicalNode == null) {
      throw new ServiceError(
          ServiceError.INSTANCE_NOT_AVAILABLE,
          "GetVariableAccessAttributes (GetDataDefinition): no object with domainId "
              + getVariableAccessAttributesRequest.getName().getDomainSpecific().getDomainID()
              + " and ItemID "
              + getVariableAccessAttributesRequest.getName().getDomainSpecific().getItemID()
              + " was found.");
    }

    Components components = new Components();
    List<TypeDescription.Structure.Components.SEQUENCE> structComponents = components.getSEQUENCE();

    for (String mmsFc : mmsFcs) {
      Fc fc = Fc.fromString(mmsFc);
      if (fc != null) {

        Collection<FcDataObject> fcDataObjects = logicalNode.getChildren(fc);
        if (fcDataObjects == null) {
          continue;
        }

        Components comp = new Components();
        List<TypeDescription.Structure.Components.SEQUENCE> doStructComponents = comp.getSEQUENCE();

        for (ModelNode child : fcDataObjects) {
          TypeSpecification typeSpecification = new TypeSpecification();
          typeSpecification.setTypeDescription(child.getMmsTypeSpec());

          TypeDescription.Structure.Components.SEQUENCE doStructComponent =
              new TypeDescription.Structure.Components.SEQUENCE();
          doStructComponent.setComponentName(new Identifier(child.getName().getBytes(UTF_8)));
          doStructComponent.setComponentType(typeSpecification);

          doStructComponents.add(doStructComponent);
        }

        Structure struct = new Structure();
        struct.setComponents(comp);

        TypeDescription fcTypeSpec = new TypeDescription();
        fcTypeSpec.setStructure(struct);

        TypeSpecification typeSpecification = new TypeSpecification();
        typeSpecification.setTypeDescription(fcTypeSpec);

        TypeDescription.Structure.Components.SEQUENCE structCom =
            new TypeDescription.Structure.Components.SEQUENCE();
        structCom.setComponentName(new Identifier(mmsFc.getBytes(UTF_8)));
        structCom.setComponentType(typeSpecification);

        structComponents.add(structCom);
      }
    }

    Structure struct = new Structure();
    struct.setComponents(components);

    TypeDescription typeSpec = new TypeDescription();
    typeSpec.setStructure(struct);

    GetVariableAccessAttributesResponse getVariableAccessAttributesResponse =
        new GetVariableAccessAttributesResponse();
    getVariableAccessAttributesResponse.setMmsDeletable(new BerBoolean(false));
    getVariableAccessAttributesResponse.setTypeDescription(typeSpec);

    return getVariableAccessAttributesResponse;
  }

  private ReadResponse handleGetDataValuesRequest(ReadRequest mmsReadRequest) throws ServiceError {

    if (mmsReadRequest == null || mmsReadRequest.getVariableAccessSpecification() == null) {
      throw new ServiceError(
          ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
          "handleGetDataValuesRequest: Got an invalid MMS packet");
    }

    VariableAccessSpecification variableAccessSpecification =
        mmsReadRequest.getVariableAccessSpecification();

    if (mmsReadRequest.getSpecificationWithResult() == null
        || mmsReadRequest.getSpecificationWithResult().value == false) {

      if (variableAccessSpecification.getListOfVariable() == null) {
        throw new ServiceError(
            ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
            "handleGetDataValuesRequest: Got an invalid MMS packet");
      }

      List<VariableDefs.SEQUENCE> listOfVariable =
          variableAccessSpecification.getListOfVariable().getSEQUENCE();

      if (listOfVariable.size() < 1) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INCONSISTENT,
            "handleGetDataValuesRequest: less than one variableAccessSpecification is not allowed");
      }

      ListOfAccessResult listOfAccessResult = new ListOfAccessResult();
      List<AccessResult> accessResults = listOfAccessResult.getAccessResult();

      synchronized (serverModel) {
        for (VariableDefs.SEQUENCE variableDef : listOfVariable) {

          FcModelNode modelNode = serverModel.getNodeFromVariableDef(variableDef);

          if (modelNode == null) {
            logger.debug("Got a GetDataValues request for a non existent model node.");
            // 10 indicates error "object-non-existent"
            AccessResult accessResult = new AccessResult();
            accessResult.setFailure(new DataAccessError(10L));
            accessResults.add(accessResult);
          } else {
            if (logger.isDebugEnabled()) {
              logger.debug("Got a GetDataValues request for node: " + modelNode);
              if (!(modelNode instanceof BasicDataAttribute)) {
                for (BasicDataAttribute bda : modelNode.getBasicDataAttributes()) {
                  logger.debug("sub BDA is:" + bda);
                }
              }
            }
            accessResults.add(getReadResult(modelNode));
          }
        }
      }

      ReadResponse readResponse = new ReadResponse();
      readResponse.setListOfAccessResult(listOfAccessResult);
      return readResponse;
    } else {
      logger.debug("Got a GetDataSetValues request.");

      if (variableAccessSpecification.getVariableListName() == null) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INCONSISTENT,
            "handleGetDataSetValuesRequest: DataSet name incorrect");
      }

      String dataSetReference =
          convertToDataSetReference(variableAccessSpecification.getVariableListName());

      if (dataSetReference == null) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INCONSISTENT,
            "handleGetDataSetValuesRequest: DataSet name incorrect");
      }

      ListOfAccessResult listOfAccessResult = new ListOfAccessResult();
      List<AccessResult> accessResults = listOfAccessResult.getAccessResult();

      if (dataSetReference.startsWith("@")) {
        DataSet dataSet = nonPersistentDataSets.get(dataSetReference);
        if (dataSet == null) {
          throw new ServiceError(
              ServiceError.PARAMETER_VALUE_INCONSISTENT,
              "handleGetDataSetValuesRequest: a DataSet with the given reference does not exist");
        }

        for (FcModelNode dsMember : dataSet) {
          accessResults.add(getReadResult(dsMember));
        }
      } else {
        synchronized (serverModel) {
          DataSet dataSet = serverModel.getDataSet(dataSetReference);

          if (dataSet == null) {
            throw new ServiceError(
                ServiceError.PARAMETER_VALUE_INCONSISTENT,
                "handleGetDataSetValuesRequest: a DataSet with the given reference does not exist");
          }

          for (FcModelNode dsMember : dataSet) {
            accessResults.add(getReadResult(dsMember));
          }
        }
      }
      ReadResponse readResponse = new ReadResponse();
      readResponse.setListOfAccessResult(listOfAccessResult);
      return readResponse;
    }
  }

  private AccessResult getReadResult(FcModelNode modelNode) {

    AccessResult accessResult = new AccessResult();

    if (modelNode.getFc() == Fc.CO && modelNode.getName().equals("SBO")) {
      // if (modelNode.getName().equals("SBO")) {
      FcModelNode cdcParent = (FcModelNode) modelNode.getParent();
      ModelNode ctlModelParent = serverModel.findModelNode(cdcParent.getReference(), Fc.CF);
      ModelNode ctlModelNode = ctlModelParent == null ? null : ctlModelParent.getChild("ctlModel");
      if (ctlModelNode == null
          || !(ctlModelNode instanceof BdaInt8)
          || ((BdaInt8) ctlModelNode).getValue() != 2) {
        logger.warn(
            "Selecting controle DO fails because ctlModel is not set to \"sbo-with-normal-security\"");
        // 3 indicates error "object_access_denied"
        accessResult.setFailure(new DataAccessError(3L));
        return accessResult;
      }
      if (!cdcParent.select(this, serverSap.timer)) {
        Data data = new Data();
        data.setVisibleString(new BerVisibleString(""));
        accessResult.setSuccess(data);
        return accessResult;
      }
      Data data = new Data();
      data.setVisibleString(new BerVisibleString("success"));
      accessResult.setSuccess(data);
      return accessResult;

      // }
      // else {
      // logger.warn("A client tried to read a control variable other than SBO. This is not
      // allowed.");
      // // 3 indicates error "object_access_denied"
      // return new AccessResult(new BerInteger(3L), null);
      // }

    }

    Data data = modelNode.getMmsDataObj();

    if (data == null) {
      // 11 indicates error "object_value_invalid"
      accessResult.setFailure(new DataAccessError(11L));
      return accessResult;
    }

    accessResult.setSuccess(data);
    return accessResult;
  }

  private WriteResponse handleSetDataValuesRequest(WriteRequest mmsWriteRequest)
      throws ServiceError {

    if (mmsWriteRequest == null
        || mmsWriteRequest.getVariableAccessSpecification() == null
        || mmsWriteRequest.getListOfData() == null) {
      throw new ServiceError(
          ServiceError.FAILED_DUE_TO_COMMUNICATIONS_CONSTRAINT,
          "handleSetDataValuesRequest: Got an invalid MMS packet");
    }

    VariableAccessSpecification variableAccessSpecification =
        mmsWriteRequest.getVariableAccessSpecification();

    List<Data> listOfData = mmsWriteRequest.getListOfData().getData();

    WriteResponse writeResponse = new WriteResponse();
    List<WriteResponse.CHOICE> mmsResponseValues = writeResponse.getCHOICE();

    if (variableAccessSpecification.getListOfVariable() != null) {
      logger.debug("Got a SetDataValues request.");

      List<VariableDefs.SEQUENCE> listOfVariable =
          variableAccessSpecification.getListOfVariable().getSEQUENCE();

      if (listOfVariable.size() < 1
          || listOfData.size() < 1
          || listOfVariable.size() != listOfData.size()) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INCONSISTENT,
            "handleSetDataValuesRequest: less than one variableAccessSpecification or data element is not allowed, or listOfData ne listOfVar");
      }

      Iterator<Data> mmsDataIterator = listOfData.iterator();

      List<BasicDataAttribute> totalBdasToBeWritten = new ArrayList<>();
      List<FcModelNode> requestedNodes = new ArrayList<>();
      int[] numBdas = new int[listOfData.size()];

      int i = -1;
      synchronized (serverModel) {
        for (VariableDefs.SEQUENCE variableDef : listOfVariable) {
          i++;
          Data mmsData = mmsDataIterator.next();

          FcModelNode modelNode = serverModel.getNodeFromVariableDef(variableDef);
          requestedNodes.add(modelNode);

          if (modelNode == null) {
            // 10 indicates error "object-non-existent"
            WriteResponse.CHOICE writeResponseChoice = new WriteResponse.CHOICE();
            writeResponseChoice.setFailure(new DataAccessError(10L));
            mmsResponseValues.add(writeResponseChoice);
          } else {

            getFirstWriteResults(
                mmsResponseValues, totalBdasToBeWritten, numBdas, i, modelNode, mmsData);
          }
        }

        writeAndFillMissingWriteResults(mmsResponseValues, totalBdasToBeWritten, numBdas);
        addPendingCommandTerminations(requestedNodes, mmsResponseValues, listOfData);
      }

    } else if (variableAccessSpecification.getVariableListName() != null) {
      logger.debug("Got a SetDataSetValues request.");

      String dataSetRef =
          convertToDataSetReference(variableAccessSpecification.getVariableListName());

      if (dataSetRef == null) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INCONSISTENT,
            "handleSetDataValuesRequest: DataSet name incorrect");
      }

      DataSet dataSet = serverModel.getDataSet(dataSetRef);
      if (dataSet == null) {
        dataSet = nonPersistentDataSets.get(dataSetRef);
      }
      if (dataSet == null) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INCONSISTENT,
            "handleSetDataValuesRequest: a DataSet with the given reference does not exist");
      }
      if (dataSet.getMembers().size() != listOfData.size()) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INCONSISTENT,
            "handleSetDataValuesRequest: number of data elements does not match DataSet size");
      }

      Iterator<Data> mmsDataIterator = listOfData.iterator();

      List<BasicDataAttribute> totalBdasToBeWritten = new ArrayList<>();
      int[] numBdas = new int[listOfData.size()];

      int i = -1;
      synchronized (serverModel) {
        for (FcModelNode dataSetMember : dataSet) {
          i++;
          Data mmsData = mmsDataIterator.next();

          getFirstWriteResults(
              mmsResponseValues, totalBdasToBeWritten, numBdas, i, dataSetMember, mmsData);
        }

        writeAndFillMissingWriteResults(mmsResponseValues, totalBdasToBeWritten, numBdas);
      }

    } else {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INAPPROPRIATE,
          "handleSetDataValuesRequest: invalid MMS request");
    }

    return writeResponse;
  }

  private void writeAndFillMissingWriteResults(
      List<WriteResponse.CHOICE> mmsResponseValues,
      List<BasicDataAttribute> totalBdasToBeWritten,
      int[] numBdas) {
    int i;
    if (totalBdasToBeWritten.size() != 0) {
      List<ServiceError> serviceErrors =
          serverSap.serverEventListener == null
              ? null
              : serverSap.serverEventListener.write(totalBdasToBeWritten);
      ListIterator<WriteResponse.CHOICE> mmsResponseIterator = mmsResponseValues.listIterator();
      if (serviceErrors == null || serviceErrors.size() != totalBdasToBeWritten.size()) {
        while (mmsResponseIterator.hasNext()) {
          if (mmsResponseIterator.next() == null) {
            mmsResponseIterator.set(writeSuccess);
          }
        }
        for (BasicDataAttribute bda : totalBdasToBeWritten) {
          if (bda.mirror != null) {
            bda.mirror.setValueFrom(bda);
          }
        }
      } else {
        i = -1;
        Iterator<ServiceError> serviceErrorIterator = serviceErrors.iterator();
        Iterator<BasicDataAttribute> bdaToBeWrittenIterator = totalBdasToBeWritten.iterator();
        while (mmsResponseIterator.hasNext()) {
          i++;
          if (mmsResponseIterator.next() == null) {
            for (int j = 0; j < numBdas[i]; j++) {
              ServiceError serviceError = serviceErrorIterator.next();
              BasicDataAttribute bda = bdaToBeWrittenIterator.next();
              if (serviceError != null) {
                WriteResponse.CHOICE writeResponseChoice = new WriteResponse.CHOICE();
                writeResponseChoice.setFailure(
                    new DataAccessError(serviceErrorToMmsError(serviceError)));
                mmsResponseIterator.set(writeResponseChoice);
              } else {
                if (bda.mirror != null) {
                  bda.mirror.setValueFrom(bda);
                }
              }
            }
          }
        }
      }
    }
  }

  private void getFirstWriteResults(
      List<WriteResponse.CHOICE> mmsResponseValues,
      List<BasicDataAttribute> totalBdasToBeWritten,
      int[] numBdas,
      int i,
      FcModelNode fcModelNode,
      Data mmsData) {
    WriteResponse.CHOICE writeResult = getWriteResult(fcModelNode, mmsData);
    if (writeResult == null) {
      FcModelNode fcModelNodeCopy = (FcModelNode) fcModelNode.copy();
      try {
        fcModelNodeCopy.setValueFromMmsDataObj(mmsData);
      } catch (ServiceError e) {
        logger.warn("SetDataValues failed because of data missmatch.", e);
        WriteResponse.CHOICE writeResponseChoice = new WriteResponse.CHOICE();
        writeResponseChoice.setFailure(new DataAccessError(serviceErrorToMmsError(e)));
        mmsResponseValues.add(writeResponseChoice);
        return;
      }

      if (fcModelNodeCopy.fc == Fc.CO) {
        // TODO timeactivate operate
        fcModelNodeCopy = (FcModelNode) fcModelNodeCopy.getChild("ctlVal");
        // TODO write origin and ctlNum if they exist
      } else {

      }

      List<BasicDataAttribute> bdas = fcModelNodeCopy.getBasicDataAttributes();
      totalBdasToBeWritten.addAll(bdas);
      numBdas[i] = bdas.size();
      mmsResponseValues.add(null);

    } else {
      mmsResponseValues.add(writeResult);
    }
  }

  // private WriteResponse.SubChoice operate(FcModelNode modelNode, Data mmsData) {
  // FcModelNode fcModelNodeCopy = (FcModelNode) modelNode.copy();
  // try {
  // fcModelNodeCopy.setValueFromMmsDataObj(mmsData);
  // } catch (ServiceError e) {
  // logger.warn("SetDataValues failed because of data missmatch.", e);
  // return new WriteResponse.SubChoice(new BerInteger(serviceErrorToMmsError(e)), null);
  // }
  //
  // // TODO timeactivate operate
  //
  // BasicDataAttribute ctlValBda = (BasicDataAttribute) fcModelNodeCopy.getChild("ctlVal");
  // List<BasicDataAttribute> bdas = new ArrayList<BasicDataAttribute>(1);
  // bdas.add(ctlValBda);
  // List<ServiceError> serviceErrors;
  // try {
  // serviceErrors = serverSap.serverEventListener.write(bdas);
  // } catch (ServiceError e) {
  // return new WriteResponse.SubChoice(new BerInteger(serviceErrorToMmsError(e)), null);
  // }
  // if (serviceErrors != null && serviceErrors.size() == bdas.size() && serviceErrors.get(1) !=
  // null) {
  // return new WriteResponse.SubChoice(new
  // BerInteger(serviceErrorToMmsError(serviceErrors.get(1))), null);
  // }
  //
  // ctlValBda.mirror.setValueFrom(ctlValBda);
  // // TODO write origin and ctlNum if they exist
  //
  // return writeSuccess;
  // }

  private int getControlModel(FcModelNode controlDataObject) {
    ModelNode ctlModelParent = serverModel.findModelNode(controlDataObject.getReference(), Fc.CF);
    ModelNode ctlModelNode = ctlModelParent == null ? null : ctlModelParent.getChild("ctlModel");
    if (ctlModelNode instanceof BdaInt8) {
      return ((BdaInt8) ctlModelNode).getValue();
    }
    return -1;
  }

  private void addPendingCommandTerminations(
      List<FcModelNode> requestedNodes,
      List<WriteResponse.CHOICE> mmsResponseValues,
      List<Data> requestData) {
    for (int i = 0; i < requestedNodes.size(); i++) {
      FcModelNode modelNode = requestedNodes.get(i);
      if (modelNode == null
          || modelNode.getFc() != Fc.CO
          || !modelNode.getName().equals("Oper")
          || i >= mmsResponseValues.size()
          || i >= requestData.size()) {
        continue;
      }
      WriteResponse.CHOICE response = mmsResponseValues.get(i);
      if (response == null || response.getSuccess() == null) {
        continue;
      }
      FcModelNode cdcParent = (FcModelNode) modelNode.getParent();
      int ctlModel = getControlModel(cdcParent);
      if (ctlModel != 3 && ctlModel != 4) {
        continue;
      }
      if (ctlModel == 4) {
        cdcParent.deselectAndRemove(this);
      }
      pendingCommandTerminations.add(
          new PendingCommandTermination(cdcParent, requestData.get(i)));
    }
  }

  private void flushPendingCommandTerminations() {
    for (PendingCommandTermination termination : pendingCommandTerminations) {
      MMSpdu mmsPdu = buildCommandTermination(termination);
      if (mmsPdu != null && !sendAnMmsPdu(mmsPdu)) {
        return;
      }
    }
    pendingCommandTerminations.clear();
  }

  private MMSpdu buildCommandTermination(PendingCommandTermination termination) {
    FcModelNode oper = (FcModelNode) termination.controlDataObject.getChild("Oper");
    if (oper == null || termination.operData == null) {
      return null;
    }

    InformationReport.ListOfAccessResult listOfAccessResult =
        new InformationReport.ListOfAccessResult();
    AccessResult accessResult = new AccessResult();
    accessResult.setSuccess(termination.operData);
    listOfAccessResult.getAccessResult().add(accessResult);

    VariableDefs variableDefs = new VariableDefs();
    variableDefs.getSEQUENCE().add(oper.getMmsVariableDef());

    VariableAccessSpecification variableAccessSpecification = new VariableAccessSpecification();
    variableAccessSpecification.setListOfVariable(variableDefs);

    InformationReport informationReport = new InformationReport();
    informationReport.setVariableAccessSpecification(variableAccessSpecification);
    informationReport.setListOfAccessResult(listOfAccessResult);

    UnconfirmedService unconfirmedService = new UnconfirmedService();
    unconfirmedService.setInformationReport(informationReport);

    UnconfirmedPDU unconfirmedPDU = new UnconfirmedPDU();
    unconfirmedPDU.setService(unconfirmedService);

    MMSpdu mmsPdu = new MMSpdu();
    mmsPdu.setUnconfirmedPDU(unconfirmedPDU);
    return mmsPdu;
  }

  private WriteResponse.CHOICE getWriteResult(FcModelNode modelNode, Data mmsData) {

    WriteResponse.CHOICE writeResponse = new WriteResponse.CHOICE();

    Fc fc = modelNode.getFc();
    if (fc == Fc.ST || fc == Fc.MX || fc == Fc.OR || fc == Fc.EX) {
      // 3 indicates error "object_access_denied"
      writeResponse.setFailure(new DataAccessError(3L));
      return writeResponse;
    }

    if (fc == Fc.CO) {
      String nodeName = modelNode.getName();
      FcModelNode cdcParent = (FcModelNode) modelNode.getParent();

      if (nodeName.equals("Oper")) {
        int ctlModel = getControlModel(cdcParent);
        if (ctlModel == -1) {
          logger.warn("Operating control DO failed because ctlModel is not set.");
          // 3 indicates error "object_access_denied"
          writeResponse.setFailure(new DataAccessError(3L));
          return writeResponse;
        }

        /* Direct control with normal security (direct-operate) */
        /* Direct control with enhanced security (direct-operate) */
        if (ctlModel == 1 || ctlModel == 3) {
          return null;
        }
        /* SBO control with normal security (operate-once or operate-many) */
        /* SBO control with enhanced security (operate-once) */
        else if (ctlModel == 2 || ctlModel == 4) {
          if (cdcParent.isSelectedBy(this)) {
            return null;
          } else {
            // 3 indicates error "object_access_denied"
            writeResponse.setFailure(new DataAccessError(3L));
            return writeResponse;
          }

        } else {
          logger.warn("SetDataValues failed because of unsupported ctlModel: " + ctlModel);
          // 9 indicates error "object_access_unsupported"
          writeResponse.setFailure(new DataAccessError(9L));
          return writeResponse;
        }
      } else if (nodeName.equals("SBOw")) {
        /* Select with value is only applicable to SBO control with enhanced security */
        if (getControlModel(cdcParent) != 4) {
          logger.warn(
              "SelectWithValue failed because ctlModel is not \"sbo-with-enhanced-security\"");
          // 3 indicates error "object_access_denied"
          writeResponse.setFailure(new DataAccessError(3L));
          return writeResponse;
        }

        FcModelNode sbowCopy = (FcModelNode) modelNode.copy();
        try {
          sbowCopy.setValueFromMmsDataObj(mmsData);
        } catch (ServiceError e) {
          writeResponse.setFailure(new DataAccessError(serviceErrorToMmsError(e)));
          return writeResponse;
        }

        if (!cdcParent.select(this, serverSap.timer)) {
          // 2 indicates error "temporarily-unavailable" (selected by another client)
          writeResponse.setFailure(new DataAccessError(2L));
          return writeResponse;
        }
        return writeSuccess;
      } else if (nodeName.equals("Cancel")) {
        int ctlModel = getControlModel(cdcParent);
        if (ctlModel != 2 && ctlModel != 4) {
          logger.warn("Cancel failed because ctlModel is not an SBO control model");
          // 9 indicates error "object_access_unsupported"
          writeResponse.setFailure(new DataAccessError(9L));
          return writeResponse;
        }
        if (cdcParent.isSelected() && !cdcParent.isSelectedBy(this)) {
          // 2 indicates error "temporarily-unavailable" (selected by another client)
          writeResponse.setFailure(new DataAccessError(2L));
          return writeResponse;
        }
        if (cdcParent.isSelectedBy(this)) {
          cdcParent.deselectAndRemove(this);
        }
        return writeSuccess;
      } else {
        logger.warn(
            "SetDataValues failed because of the operation is not allowed yet: "
                + modelNode.getName());
        // 9 indicates error "object_access_unsupported"
        writeResponse.setFailure(new DataAccessError(9L));
        return writeResponse;
      }
    } else if (fc == Fc.RP) {

      if (modelNode instanceof Rcb) {
        // 3 indicates error "object_access_denied"
        writeResponse.setFailure(new DataAccessError(3L));
        return writeResponse;
      }

      FcModelNode fcModelNodeCopy = (FcModelNode) modelNode.copy();

      try {
        fcModelNodeCopy.setValueFromMmsDataObj(mmsData);
      } catch (ServiceError e) {
        WriteResponse.CHOICE writeResponseChoice = new WriteResponse.CHOICE();
        writeResponseChoice.setFailure(new DataAccessError(serviceErrorToMmsError(e)));
        return writeResponseChoice;
      }

      Urcb urcb = (Urcb) modelNode.getParent();

      String nodeName = modelNode.getName();

      synchronized (urcb) {
        if (nodeName.equals("RptEna")) {
          BdaBoolean rptEnaNode = (BdaBoolean) fcModelNodeCopy;
          if (rptEnaNode.getValue()) {
            if (urcb.dataSet == null) {
              logger.info("client tried to enable RCB even though there is no configured data set");
              // 3 indicates error "object_access_denied"
              writeResponse.setFailure(new DataAccessError(3L));
              return writeResponse;
            }
            if (urcb.reserved == null) {
              urcb.reserved = this;
              urcb.enable();
              rsvdURCBs.add(urcb);
              ((BdaBoolean) modelNode).setValue(true);
              return writeSuccess;
            } else if (urcb.reserved == this) {
              urcb.enable();
              ((BdaBoolean) modelNode).setValue(true);
              return writeSuccess;
            } else {
              // 3 indicates error "object_access_denied"
              writeResponse.setFailure(new DataAccessError(3L));
              return writeResponse;
            }

          } else {
            // disable reporting
            if (urcb.reserved == this) {
              urcb.disable();
              ((BdaBoolean) modelNode).setValue(false);
              return writeSuccess;
            } else {
              // 3 indicates error "object_access_denied"
              writeResponse.setFailure(new DataAccessError(3L));
              return writeResponse;
            }
          }
        } else if (nodeName.equals("Resv")) {
          BdaBoolean rptResvNode = (BdaBoolean) fcModelNodeCopy;
          if (rptResvNode.getValue()) {

            if (urcb.reserved == null) {
              urcb.reserved = this;
              urcb.getResv().setValue(true);
              rsvdURCBs.add(urcb);
              return writeSuccess;
            } else if (urcb.reserved == this) {
              return writeSuccess;
            } else {
              // 3 indicates error "object_access_denied"
              writeResponse.setFailure(new DataAccessError(3L));
              return writeResponse;
            }
          } else {
            if (urcb.reserved == this) {
              urcb.reserved = null;
              urcb.getResv().setValue(false);
              rsvdURCBs.remove(urcb);
              return writeSuccess;
            } else {
              // 3 indicates error "object_access_denied"
              writeResponse.setFailure(new DataAccessError(3L));
              return writeResponse;
            }
          }

        } else if (nodeName.equals("DatSet")) {
          if ((urcb.reserved == null || urcb.reserved == this) && !urcb.enabled) {
            String dataSetRef =
                ((BdaVisibleString) fcModelNodeCopy).getStringValue().replace('$', '.');
            if (dataSetRef.isEmpty()) {
              urcb.dataSet = null;
              ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) fcModelNodeCopy);
              return writeSuccess;

            } else {
              DataSet dataSet = serverModel.getDataSet(dataSetRef);
              if (dataSet == null) {
                dataSet = nonPersistentDataSets.get(dataSetRef);
              }
              if (dataSet != null) {
                urcb.dataSet = dataSet;
                ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) fcModelNodeCopy);
                return writeSuccess;
              } else {
                logger.info(
                    "Client tried to set dataSetReference of URCB to non existant data set.");
                // 3 indicates error "object_access_denied"
                writeResponse.setFailure(new DataAccessError(3L));
                return writeResponse;
              }
            }
          } else {
            logger.info(
                "Client tried to write RCB parameter even though URCB is reserved by other client or already enabled.");
            // 3 indicates error "object_access_denied"
            writeResponse.setFailure(new DataAccessError(3L));
            return writeResponse;
          }
        } else if (nodeName.equals("OptFlds")) {
          if ((urcb.reserved == null || urcb.reserved == this) && !urcb.enabled) {
            if (!((BdaOptFlds) fcModelNodeCopy).isBufferOverflow()
                && !((BdaOptFlds) fcModelNodeCopy).isConfigRevision()
                && !((BdaOptFlds) fcModelNodeCopy).isDataReference()
                && !((BdaOptFlds) fcModelNodeCopy).isEntryId()) {
              ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) fcModelNodeCopy);
              return writeSuccess;
            } else {
              logger.info("Client tried to write OptFlds with usupported field set to true.");
              // 3 indicates error "object_access_denied"
              writeResponse.setFailure(new DataAccessError(3L));
              return writeResponse;
            }
          } else {
            logger.info(
                "Client tried to write RCB parameter even though URCB is reserved by other client or already enabled.");
            // 3 indicates error "object_access_denied"
            writeResponse.setFailure(new DataAccessError(3L));
            return writeResponse;
          }

        } else if (nodeName.equals("GI")) {

          if ((urcb.reserved == this)
              && urcb.enabled
              && ((BdaTriggerConditions) urcb.getChild("TrgOps")).isGeneralInterrogation()) {
            urcb.generalInterrogation();
            return writeSuccess;
          } else {
            logger.info(
                "Client tried to initiate a general interrogation even though URCB is not enabled by this client or general interrogation is not enabled in the trigger options.");
            // 3 indicates error "object_access_denied"
            writeResponse.setFailure(new DataAccessError(3L));
            return writeResponse;
          }

        } else if (nodeName.equals("RptID")
            || nodeName.equals("BufTm")
            || nodeName.equals("TrgOps")
            || nodeName.equals("IntgPd")) {
          if ((urcb.reserved == null || urcb.reserved == this) && !urcb.enabled) {
            ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) fcModelNodeCopy);
            return writeSuccess;
          } else {
            // 3 indicates error "object_access_denied"
            writeResponse.setFailure(new DataAccessError(3L));
            return writeResponse;
          }

        } else {
          // nodes sqnum, ConfRev, and owner may not be read
          // 3 indicates error "object_access_denied"
          writeResponse.setFailure(new DataAccessError(3L));
          return writeResponse;
        }
      }

    } else if (fc == Fc.BR) {

      return handleBrcbWrite(modelNode, mmsData);

    } else {

      return null;
    }
  }

  private WriteResponse.CHOICE handleBrcbWrite(FcModelNode modelNode, Data mmsData) {
    if (modelNode instanceof Brcb || !(modelNode.getParent() instanceof Brcb)) {
      return brcbWriteFailure(3);
    }

    Brcb brcb = (Brcb) modelNode.getParent();
    BrcbState state = getBrcbState(brcb);

    FcModelNode valueCopy;
    try {
      valueCopy = (FcModelNode) modelNode.copy();
      valueCopy.setValueFromMmsDataObj(mmsData);
    } catch (ServiceError e) {
      return brcbWriteFailure(serviceErrorToMmsError(e));
    }

    String nodeName = modelNode.getName();

    synchronized (state) {
      boolean controlledByOther =
          (state.reservedBy != null && state.reservedBy != this)
              || (state.enabled && state.association != null && state.association != this);

      if (nodeName.equals("RptEna")) {
        if (controlledByOther) {
          return brcbWriteFailure(3);
        }
        if (((BdaBoolean) valueCopy).getValue()) {
          if (brcb.dataSet == null) {
            logger.info("Client tried to enable BRCB even though there is no configured data set");
            return brcbWriteFailure(3);
          }
          state.enable(this);
          ((BdaBoolean) modelNode).setValue(true);
        } else {
          state.disable();
          ((BdaBoolean) modelNode).setValue(false);
        }
        return writeSuccess;

      } else if (nodeName.equals("ResvTms")) {
        if (controlledByOther) {
          return brcbWriteFailure(3);
        }
        short resvTime = ((BdaInt16) valueCopy).getValue();
        if (state.reservedBy == null || state.reservedBy == this) {
          state.reservedBy = resvTime > 0 ? this : null;
          ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) valueCopy);
          return writeSuccess;
        }
        return brcbWriteFailure(3);

      } else if (nodeName.equals("PurgeBuf")) {
        if (controlledByOther) {
          return brcbWriteFailure(3);
        }
        if (((BdaBoolean) valueCopy).getValue()) {
          state.purge();
        }
        ((BdaBoolean) modelNode).setValue(false);
        return writeSuccess;

      } else if (nodeName.equals("EntryID")) {
        if (controlledByOther) {
          return brcbWriteFailure(3);
        }
        state.applyEntryId(((BdaOctetString) valueCopy).getValue());
        ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) valueCopy);
        return writeSuccess;

      } else if (nodeName.equals("DatSet")) {
        if (state.enabled || (state.reservedBy != null && state.reservedBy != this)) {
          return brcbWriteFailure(3);
        }
        String dataSetReference =
            ((BdaVisibleString) valueCopy).getStringValue().replace('$', '.');
        if (dataSetReference.isEmpty()) {
          brcb.dataSet = null;
          ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) valueCopy);
          return writeSuccess;
        }
        DataSet dataSet = serverModel.getDataSet(dataSetReference);
        if (dataSet == null) {
          dataSet = nonPersistentDataSets.get(dataSetReference);
        }
        if (dataSet == null) {
          logger.info("Client tried to set dataSetReference of BRCB to non existant data set.");
          return brcbWriteFailure(3);
        }
        brcb.dataSet = dataSet;
        ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) valueCopy);
        return writeSuccess;

      } else if (nodeName.equals("OptFlds")) {
        if (state.enabled || (state.reservedBy != null && state.reservedBy != this)) {
          return brcbWriteFailure(3);
        }
        BdaOptFlds optFlds = (BdaOptFlds) valueCopy;
        if (optFlds.isDataReference() || optFlds.isSegmentation()) {
          logger.info("Client tried to write OptFlds with unsupported field set to true.");
          return brcbWriteFailure(3);
        }
        ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) valueCopy);
        return writeSuccess;

      } else if (nodeName.equals("RptID")
          || nodeName.equals("BufTm")
          || nodeName.equals("TrgOps")
          || nodeName.equals("IntgPd")) {
        if (state.enabled || (state.reservedBy != null && state.reservedBy != this)) {
          return brcbWriteFailure(3);
        }
        ((BasicDataAttribute) modelNode).setValueFrom((BasicDataAttribute) valueCopy);
        return writeSuccess;

      } else if (nodeName.equals("GI")) {
        if (state.enabled
            && state.association == this
            && brcb.getTrgOps().isGeneralInterrogation()) {
          state.generalInterrogation();
          ((BdaBoolean) modelNode).setValue(false);
          return writeSuccess;
        }
        return brcbWriteFailure(3);
      }

      return brcbWriteFailure(3);
    }
  }

  private static WriteResponse.CHOICE brcbWriteFailure(int mmsError) {
    WriteResponse.CHOICE writeResponseChoice = new WriteResponse.CHOICE();
    writeResponseChoice.setFailure(new DataAccessError((long) mmsError));
    return writeResponseChoice;
  }

  private MMSpdu buildBrcbReport(Brcb brcb, BufferedReport report) {
    if (brcb.dataSet == null) {
      return null;
    }

    BdaOptFlds optFlds = brcb.getOptFlds();

    InformationReport.ListOfAccessResult listOfAccessResult =
        new InformationReport.ListOfAccessResult();
    List<AccessResult> accessResults = listOfAccessResult.getAccessResult();

    AccessResult accessResult = new AccessResult();
    accessResult.setSuccess(brcb.getRptId().getMmsDataObj());
    accessResults.add(accessResult);

    accessResult = new AccessResult();
    accessResult.setSuccess(optFlds.getMmsDataObj());
    accessResults.add(accessResult);

    if (optFlds.isSequenceNumber()) {
      Data data = new Data();
      data.setUnsigned(new BerInteger(report.sqNum));
      accessResult = new AccessResult();
      accessResult.setSuccess(data);
      accessResults.add(accessResult);
    }

    if (optFlds.isReportTimestamp()) {
      BdaEntryTime entryTime = new BdaEntryTime(null, null, null, false, false);
      entryTime.setTimestamp(report.timeOfEntry);
      accessResult = new AccessResult();
      accessResult.setSuccess(entryTime.getMmsDataObj());
      accessResults.add(accessResult);
    }

    if (optFlds.isDataSetName()) {
      accessResult = new AccessResult();
      accessResult.setSuccess(brcb.getDatSet().getMmsDataObj());
      accessResults.add(accessResult);
    }

    if (optFlds.isBufferOverflow()) {
      Data data = new Data();
      data.setBool(new BerBoolean(report.bufOvfl));
      accessResult = new AccessResult();
      accessResult.setSuccess(data);
      accessResults.add(accessResult);
    }

    if (optFlds.isEntryId()) {
      Data data = new Data();
      data.setOctetString(new BerOctetString(encodeEntryId(report.entryId)));
      accessResult = new AccessResult();
      accessResult.setSuccess(data);
      accessResults.add(accessResult);
    }

    if (optFlds.isConfigRevision()) {
      accessResult = new AccessResult();
      accessResult.setSuccess(brcb.getConfRev().getMmsDataObj());
      accessResults.add(accessResult);
    }

    List<FcModelNode> dataSetMembers = brcb.dataSet.getMembers();
    int dataSetSize = dataSetMembers.size();

    byte[] inclusionStringArray = new byte[(dataSetSize - 1) / 8 + 1];
    for (int i = 0; i < dataSetSize; i++) {
      if (report.reasons.containsKey(dataSetMembers.get(i))) {
        inclusionStringArray[i / 8] = (byte) (inclusionStringArray[i / 8] | 1 << (7 - i % 8));
      }
    }

    Data inclusionData = new Data();
    inclusionData.setBitString(new BerBitString(inclusionStringArray, dataSetSize));
    accessResult = new AccessResult();
    accessResult.setSuccess(inclusionData);
    accessResults.add(accessResult);

    for (FcModelNode dataSetMember : dataSetMembers) {
      if (report.reasons.containsKey(dataSetMember)) {
        accessResult = new AccessResult();
        accessResult.setSuccess(dataSetMember.getMmsDataObj());
        accessResults.add(accessResult);
      }
    }

    if (optFlds.isReasonForInclusion()) {
      for (FcModelNode dataSetMember : dataSetMembers) {
        BdaReasonForInclusion reasonForInclusion = report.reasons.get(dataSetMember);
        if (reasonForInclusion != null) {
          accessResult = new AccessResult();
          accessResult.setSuccess(reasonForInclusion.getMmsDataObj());
          accessResults.add(accessResult);
        }
      }
    }

    ObjectName objectName = new ObjectName();
    objectName.setVmdSpecific(new Identifier("RPT".getBytes(UTF_8)));

    VariableAccessSpecification varAccSpec = new VariableAccessSpecification();
    varAccSpec.setVariableListName(objectName);

    InformationReport infoReport = new InformationReport();
    infoReport.setVariableAccessSpecification(varAccSpec);
    infoReport.setListOfAccessResult(listOfAccessResult);

    UnconfirmedService unconfirmedService = new UnconfirmedService();
    unconfirmedService.setInformationReport(infoReport);

    UnconfirmedPDU unconfirmedPDU = new UnconfirmedPDU();
    unconfirmedPDU.setService(unconfirmedService);

    MMSpdu mmsPdu = new MMSpdu();
    mmsPdu.setUnconfirmedPDU(unconfirmedPDU);

    return mmsPdu;
  }

  private static final class PendingCommandTermination {

    final FcModelNode controlDataObject;
    final Data operData;

    PendingCommandTermination(FcModelNode controlDataObject, Data operData) {
      this.controlDataObject = controlDataObject;
      this.operData = operData;
    }
  }

  private static final class BufferedReport {

    final long entryId;
    final short sqNum;
    final long timeOfEntry;
    final Map<FcModelNode, BdaReasonForInclusion> reasons;
    boolean bufOvfl;
    boolean sent;

    BufferedReport(
        long entryId,
        short sqNum,
        long timeOfEntry,
        Map<FcModelNode, BdaReasonForInclusion> reasons) {
      this.entryId = entryId;
      this.sqNum = sqNum;
      this.timeOfEntry = timeOfEntry;
      this.reasons = reasons;
    }
  }

  private static final class BufferedReportListener extends Urcb {

    private final BrcbState state;

    BufferedReportListener(BrcbState state) {
      super(state.brcb.getReference(), new ArrayList<FcModelNode>());
      this.state = state;
    }

    @Override
    public BdaTriggerConditions getTrgOps() {
      return state.brcb.getTrgOps();
    }

    @Override
    void report(BasicDataAttribute bda, boolean dchg, boolean qchg, boolean dupd) {
      state.onEvent(bda, dchg, qchg, dupd);
    }
  }

  private static final class BrcbState {

    final Brcb brcb;
    final LinkedHashMap<FcModelNode, BdaReasonForInclusion> pendingReasons = new LinkedHashMap<>();
    final Deque<BufferedReport> bufferedReports = new ArrayDeque<>();
    ServerAssociation association;
    ServerAssociation reservedBy;
    boolean enabled;
    BufferedReportListener listener;
    ScheduledFuture<?> bufTmFuture;
    Timer integrityTimer;
    long entryIdCounter;
    long lastSentEntryId;
    boolean overflow;

    BrcbState(Brcb brcb) {
      this.brcb = brcb;
    }

    synchronized void enable(ServerAssociation association) {
      boolean newAssociation = this.association != association;
      this.association = association;
      if (listener == null) {
        listener = new BufferedReportListener(this);
      }
      if (!enabled) {
        registerListener();
        enabled = true;
      }
      if (newAssociation) {
        lastSentEntryId = 0;
      }
      brcb.getRptEna().setValue(true);
      startIntegrityTimer();
      snapshotPendingReasons();
      trySend();
    }

    synchronized void disable() {
      enabled = false;
      unregisterListener();
      cancelTimers();
    }

    synchronized void detach(ServerAssociation association) {
      cancelTimers();
      if (this.association == association) {
        this.association = null;
        if (enabled) {
          enabled = false;
          unregisterListener();
          brcb.getRptEna().setValue(false);
        }
        lastSentEntryId = 0;
      }
      if (reservedBy == association) {
        reservedBy = null;
      }
    }

    synchronized void purge() {
      bufferedReports.clear();
      pendingReasons.clear();
      overflow = false;
      lastSentEntryId = 0;
      cancelBufferTimeTimer();
      brcb.getEntryId().setValue(new byte[8]);
      brcb.getTimeOfEntry().setDefault();
    }

    synchronized void applyEntryId(byte[] entryId) {
      long requestedEntryId = decodeEntryId(entryId);
      if (bufferedReports.isEmpty()) {
        if (requestedEntryId > lastSentEntryId) {
          overflow = true;
          lastSentEntryId = requestedEntryId;
        }
        return;
      }

      long oldestEntryId = bufferedReports.peekFirst().entryId;
      long newestEntryId = bufferedReports.peekLast().entryId;

      if (requestedEntryId == 0) {
        lastSentEntryId = 0;
      } else if (requestedEntryId < oldestEntryId) {
        // The requested entry has already been acknowledged and removed. Keep newer entries.
      } else if (requestedEntryId <= newestEntryId) {
        while (!bufferedReports.isEmpty() && bufferedReports.peekFirst().entryId <= requestedEntryId) {
          bufferedReports.pollFirst();
        }
        lastSentEntryId = requestedEntryId;
      } else {
        overflow = true;
        lastSentEntryId = newestEntryId;
      }
      trySend();
    }

    synchronized void onEvent(BasicDataAttribute bda, boolean dchg, boolean qchg, boolean dupd) {
      if (!enabled || brcb.dataSet == null) {
        return;
      }

      FcModelNode memberFound = null;
      FcModelNode fcModelNode = bda;
      while (memberFound == null) {
        for (FcModelNode member : brcb.dataSet) {
          if (member == fcModelNode) {
            memberFound = fcModelNode;
            break;
          }
        }
        if (memberFound != null) {
          break;
        }
        if (!(fcModelNode.parent instanceof FcModelNode)) {
          return;
        }
        fcModelNode = (FcModelNode) fcModelNode.parent;
      }

      BdaReasonForInclusion reasonForInclusion = pendingReasons.get(memberFound);
      if (reasonForInclusion == null) {
        reasonForInclusion = new BdaReasonForInclusion(null);
        pendingReasons.put(memberFound, reasonForInclusion);
      }

      if (dchg) {
        reasonForInclusion.setDataChange(true);
      }
      if (dupd) {
        reasonForInclusion.setDataUpdate(true);
      } else if (qchg) {
        reasonForInclusion.setQualityChange(true);
      }

      if (association != null && bufTmFuture == null) {
        ServerAssociation currentAssociation = association;
        long bufferTime = brcb.getBufTm().getValue();
        try {
          bufTmFuture =
              currentAssociation.executor.schedule(
                  new Runnable() {
                    @Override
                    public void run() {
                      synchronized (BrcbState.this) {
                        bufTmFuture = null;
                        snapshotPendingReasons();
                        trySend();
                      }
                    }
                  },
                  bufferTime,
                  TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
          snapshotPendingReasons();
        }
      }
    }

    synchronized void generalInterrogation() {
      if (!enabled || brcb.dataSet == null) {
        return;
      }
      LinkedHashMap<FcModelNode, BdaReasonForInclusion> reasons = new LinkedHashMap<>();
      for (FcModelNode member : brcb.dataSet) {
        BdaReasonForInclusion reasonForInclusion = new BdaReasonForInclusion(null);
        reasonForInclusion.setGeneralInterrogation(true);
        reasons.put(member, reasonForInclusion);
      }
      createEntry(reasons);
      trySend();
    }

    private void integrityReport() {
      if (brcb.dataSet == null) {
        return;
      }
      LinkedHashMap<FcModelNode, BdaReasonForInclusion> reasons = new LinkedHashMap<>();
      for (FcModelNode member : brcb.dataSet) {
        BdaReasonForInclusion reasonForInclusion = new BdaReasonForInclusion(null);
        reasonForInclusion.setIntegrity(true);
        reasons.put(member, reasonForInclusion);
      }
      createEntry(reasons);
    }

    private void createEntry(Map<FcModelNode, BdaReasonForInclusion> reasons) {
      long entryId = ++entryIdCounter;
      long timeOfEntry = System.currentTimeMillis();
      short sqNum = brcb.getSqNum().getValue();
      brcb.getSqNum().setValue((short) (sqNum + 1));
      brcb.getEntryId().setValue(encodeEntryId(entryId));
      brcb.getTimeOfEntry().setTimestamp(timeOfEntry);
      enqueue(new BufferedReport(entryId, sqNum, timeOfEntry, reasons));
    }

    private void enqueue(BufferedReport report) {
      while (bufferedReports.size() >= MAX_BUFFERED_REPORTS) {
        BufferedReport dropped = bufferedReports.pollFirst();
        if (dropped != null) {
          if (!dropped.sent) {
            overflow = true;
          }
          if (lastSentEntryId < dropped.entryId) {
            lastSentEntryId = dropped.entryId;
          }
        }
      }
      if (overflow) {
        report.bufOvfl = true;
        overflow = false;
      }
      bufferedReports.addLast(report);
    }

    private void snapshotPendingReasons() {
      if (pendingReasons.isEmpty()) {
        return;
      }
      LinkedHashMap<FcModelNode, BdaReasonForInclusion> reasons =
          new LinkedHashMap<>(pendingReasons);
      pendingReasons.clear();
      createEntry(reasons);
    }

    private void trySend() {
      if (!enabled || association == null) {
        return;
      }
      ServerAssociation currentAssociation = association;
      for (BufferedReport report : bufferedReports) {
        if (report.entryId <= lastSentEntryId) {
          continue;
        }
        MMSpdu mmsPdu = currentAssociation.buildBrcbReport(brcb, report);
        if (mmsPdu == null) {
          lastSentEntryId = report.entryId;
          continue;
        }
        if (!currentAssociation.sendAnMmsPdu(mmsPdu)) {
          return;
        }
        report.sent = true;
        lastSentEntryId = report.entryId;
      }
    }

    private void registerListener() {
      if (brcb.dataSet == null) {
        return;
      }
      for (FcModelNode dataSetMember : brcb.dataSet) {
        for (BasicDataAttribute bda : dataSetMember.getBasicDataAttributes()) {
          if (bda.dchg && brcb.getTrgOps().isDataChange() && bda.chgRcbs != null) {
            synchronized (bda.chgRcbs) {
              if (!bda.chgRcbs.contains(listener)) {
                bda.chgRcbs.add(listener);
              }
            }
          } else if (bda.qchg && brcb.getTrgOps().isQualityChange() && bda.chgRcbs != null) {
            synchronized (bda.chgRcbs) {
              if (!bda.chgRcbs.contains(listener)) {
                bda.chgRcbs.add(listener);
              }
            }
          }
          if (bda.dupd && brcb.getTrgOps().isDataUpdate() && bda.dupdRcbs != null) {
            synchronized (bda.dupdRcbs) {
              if (!bda.dupdRcbs.contains(listener)) {
                bda.dupdRcbs.add(listener);
              }
            }
          }
        }
      }
    }

    private void unregisterListener() {
      if (brcb.dataSet == null || listener == null) {
        return;
      }
      for (FcModelNode dataSetMember : brcb.dataSet) {
        for (BasicDataAttribute bda : dataSetMember.getBasicDataAttributes()) {
          if (bda.chgRcbs != null) {
            synchronized (bda.chgRcbs) {
              bda.chgRcbs.remove(listener);
            }
          }
          if (bda.dupdRcbs != null) {
            synchronized (bda.dupdRcbs) {
              bda.dupdRcbs.remove(listener);
            }
          }
        }
      }
    }

    private void startIntegrityTimer() {
      cancelIntegrityTimer();
      if (!brcb.getTrgOps().isIntegrity()) {
        return;
      }
      long integrityPeriod = brcb.getIntgPd().getValue();
      if (integrityPeriod < 10) {
        return;
      }
      integrityTimer = new Timer();
      integrityTimer.schedule(
          new TimerTask() {
            @Override
            public void run() {
              synchronized (BrcbState.this) {
                if (!enabled || association == null) {
                  return;
                }
                integrityReport();
                trySend();
              }
            }
          },
          integrityPeriod,
          integrityPeriod);
    }

    private void cancelTimers() {
      cancelBufferTimeTimer();
      cancelIntegrityTimer();
    }

    private void cancelBufferTimeTimer() {
      if (bufTmFuture != null) {
        bufTmFuture.cancel(false);
        bufTmFuture = null;
      }
    }

    private void cancelIntegrityTimer() {
      if (integrityTimer != null) {
        integrityTimer.cancel();
        integrityTimer = null;
      }
    }
  }

  private int serviceErrorToMmsError(ServiceError e) {
    switch (e.getErrorCode()) {
      case ServiceError.FAILED_DUE_TO_SERVER_CONSTRAINT:
        return 1;
      case ServiceError.INSTANCE_LOCKED_BY_OTHER_CLIENT:
        return 2;
      case ServiceError.ACCESS_VIOLATION:
        return 3;
      case ServiceError.TYPE_CONFLICT:
        return 7;
      case ServiceError.INSTANCE_NOT_AVAILABLE:
        return 10;
      case ServiceError.PARAMETER_VALUE_INCONSISTENT:
        return 11;
      default:
        return 9;
    }
  }

  private GetNameListResponse handleGetDataSetNamesRequest(GetNameListRequest getNameListRequest)
      throws ServiceError {

    BerVisibleString domainSpecific = getNameListRequest.getObjectScope().getDomainSpecific();

    List<String> dsList = null;
    if (domainSpecific == null) {
      dsList = new ArrayList<>(nonPersistentDataSets.size());
      for (String dataSet : nonPersistentDataSets.keySet()) {
        dsList.add(dataSet);
      }
    } else {
      dsList = serverModel.getDataSetNames(domainSpecific.toString());
    }

    insertRef = true;
    if (getNameListRequest.getContinueAfter() != null) {
      continueAfter = getNameListRequest.getContinueAfter().toString();
      insertRef = false;
    }

    ListOfIdentifier listOf = new ListOfIdentifier();
    List<Identifier> identifiers = listOf.getIdentifier();

    int identifierSize = 0;
    boolean moreFollows = false;

    if (dsList != null) {
      for (String dsRef : dsList) {
        if (insertRef == true) {
          if (identifierSize > negotiatedMaxPduSize - 200) {
            moreFollows = true;
            logger.info("maxMMSPduSize reached");
            break;
          }
          identifiers.add(new Identifier(dsRef.getBytes(UTF_8)));
          identifierSize += dsRef.length() + 2;
        } else {
          if (dsRef.equals(continueAfter)) {
            insertRef = true;
          }
        }
      }
    }

    GetNameListResponse getNameListResponse = new GetNameListResponse();
    getNameListResponse.setListOfIdentifier(listOf);
    getNameListResponse.setMoreFollows(new BerBoolean(moreFollows));

    return getNameListResponse;
  }

  private GetNamedVariableListAttributesResponse handleGetDataSetDirectoryRequest(
      ObjectName mmsGetNamedVarListAttReq) throws ServiceError {

    String dataSetReference = convertToDataSetReference(mmsGetNamedVarListAttReq);

    if (dataSetReference == null) {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INAPPROPRIATE,
          "DataSet name is incorrect.");
    }

    DataSet dataSet;

    if (dataSetReference.startsWith("@")) {
      dataSet = nonPersistentDataSets.get(dataSetReference);
    } else {
      dataSet = serverModel.getDataSet(dataSetReference);
    }

    if (dataSet == null) {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INAPPROPRIATE,
          "DataSet with that reference is does not exist.");
    }

    VariableDefs variableDefs = new VariableDefs();

    List<VariableDefs.SEQUENCE> listOfVariable = variableDefs.getSEQUENCE();

    for (FcModelNode member : dataSet) {
      listOfVariable.add(member.getMmsVariableDef());
    }

    GetNamedVariableListAttributesResponse getNamedVariableListAttributesResponse =
        new GetNamedVariableListAttributesResponse();
    getNamedVariableListAttributesResponse.setListOfVariable(variableDefs);
    getNamedVariableListAttributesResponse.setMmsDeletable(new BerBoolean(dataSet.isDeletable()));

    return getNamedVariableListAttributesResponse;
  }

  private DefineNamedVariableListResponse handleCreateDataSetRequest(
      DefineNamedVariableListRequest mmsDefineNamedVariableListRequest) throws ServiceError {
    if (mmsDefineNamedVariableListRequest == null
        || mmsDefineNamedVariableListRequest.getListOfVariable() == null) {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INCONSISTENT,
          "handleCreateDataSetRequest: invalid MMS request");
    }

    String dataSetReference =
        convertToDataSetReference(mmsDefineNamedVariableListRequest.getVariableListName());
    if (dataSetReference == null) {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INCONSISTENT,
          "handleCreateDataSetRequest: invalid MMS request (No DataSet Name Specified)");
    }

    List<VariableDefs.SEQUENCE> nameList =
        mmsDefineNamedVariableListRequest.getListOfVariable().getSEQUENCE();

    List<FcModelNode> dataSetMembers = new ArrayList<>(nameList.size());

    for (VariableDefs.SEQUENCE variableDef : nameList) {
      FcModelNode member = serverModel.getNodeFromVariableDef(variableDef);
      if (member == null) {
        throw new ServiceError(
            ServiceError.INSTANCE_NOT_AVAILABLE,
            "handleCreateDataSetRequest: a referenced model node does not exist");
      }
      dataSetMembers.add(member);
    }

    DataSet dataSet = new DataSet(dataSetReference, dataSetMembers, true);

    if (dataSetReference.startsWith("@")) {
      if (nonPersistentDataSets.containsKey(dataSetReference)) {
        throw new ServiceError(
            ServiceError.PARAMETER_VALUE_INAPPROPRIATE, "data set with that name exists already");
      }
      nonPersistentDataSets.put(dataSetReference, dataSet);
    } else {
      serverModel.addDataSet(dataSet);
    }

    return new DefineNamedVariableListResponse();
  }

  private DeleteNamedVariableListResponse handleDeleteDataSetRequest(
      DeleteNamedVariableListRequest mmsDelNamVarListReq) throws ServiceError {
    if (mmsDelNamVarListReq == null
        || mmsDelNamVarListReq.getListOfVariableListName() == null
        || mmsDelNamVarListReq.getListOfVariableListName().getObjectName() == null
        || mmsDelNamVarListReq.getListOfVariableListName().getObjectName().isEmpty()) {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INCONSISTENT,
          "handleDeleteDataSetRequest: invalid MMS request (No DataSet Name Specified)");
    }

    String dataSetReference =
        convertToDataSetReference(
            mmsDelNamVarListReq.getListOfVariableListName().getObjectName().get(0));
    if (dataSetReference == null) {
      throw new ServiceError(
          ServiceError.PARAMETER_VALUE_INCONSISTENT,
          "handleDeleteDataSetRequest: invalid DataSet name");
    }

    DeleteNamedVariableListResponse deleteNamedVariableListResponse =
        new DeleteNamedVariableListResponse();

    if (dataSetReference.startsWith("@")) {
      if (nonPersistentDataSets.remove(dataSetReference) == null) {
        deleteNamedVariableListResponse.setNumberMatched(new Unsigned32(0));
        deleteNamedVariableListResponse.setNumberDeleted(new Unsigned32(0));
        return deleteNamedVariableListResponse;
      } else {
        deleteNamedVariableListResponse.setNumberMatched(new Unsigned32(1));
        deleteNamedVariableListResponse.setNumberDeleted(new Unsigned32(1));
        return deleteNamedVariableListResponse;
      }
    } else {
      synchronized (serverModel) {
        if (serverModel.removeDataSet(dataSetReference) == null) {
          if (serverModel.getDataSet(dataSetReference) == null) {
            // DataSet with the name does not exist.
            deleteNamedVariableListResponse.setNumberMatched(new Unsigned32(0));
            deleteNamedVariableListResponse.setNumberDeleted(new Unsigned32(0));
            return deleteNamedVariableListResponse;
          } else {
            // DataSet exists but is not deletable
            deleteNamedVariableListResponse.setNumberMatched(new Unsigned32(1));
            deleteNamedVariableListResponse.setNumberDeleted(new Unsigned32(0));
            return deleteNamedVariableListResponse;
          }
        } else {
          deleteNamedVariableListResponse.setNumberMatched(new Unsigned32(1));
          deleteNamedVariableListResponse.setNumberDeleted(new Unsigned32(1));
          return deleteNamedVariableListResponse;
        }
      }
    }
  }

  void close() {
    cleanUpConnection();
    executor.shutdown();
    if (acseAssociation != null) {
      acseAssociation.disconnect();
    }
  }
}
