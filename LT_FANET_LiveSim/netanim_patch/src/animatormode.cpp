/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Author: John Abraham <john.abraham.in@gmail.com>
 * Contributions: Eugene Kalishenko <ydginster@gmail.com> (Open Source and Linux Laboratory http://dev.osll.ru/)
 * 		  Dmitrii Shakshin <d.shakshin@gmail.com> (Open Source and Linux Laboratory http://dev.osll.ru/)
 */

#include "common.h"
#include "animatormode.h"
#include "animatorscene.h"
#include "animatorview.h"
#include "animxmlparser.h"
#include "animlink.h"
#include "animresource.h"
#include "statsmode.h"
#include "animpropertybrowser.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QPen>
#include <QSignalBlocker>
#include <cerrno>
#include <cstring>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>



namespace netanim
{

NS_LOG_COMPONENT_DEFINE ("AnimatorMode");

AnimatorMode * pAnimatorMode = 0;

AnimatorMode::AnimatorMode ():
  m_version (0),
  m_playing (false),
  m_updateRateTimer (0),
  m_currentTime (0),
  m_currentZoomFactor (1),
  m_showWiressCircles (false),
  m_parsedMaxSimulationTime (5000),
  m_oldTimelineValue (0),
  m_simulationCompleted (false),
  m_showPacketMetaInfo (true),
  m_showPackets (true),
  m_fastForwarding (false),
  m_lastPacketEventTime (-1),
  m_pauseAtTime (65535),
  m_pauseAtTimeTriggered (false),
  m_backgroundExists (false),
  m_parsingXMLDialog (0),
  m_transientDialog (0),
  m_liveListenFd (-1),
  m_liveClientFd (-1),
  m_liveAcceptNotifier (0),
  m_liveReadNotifier (0),
  m_livePort (0),
  m_liveMode (false),
  m_liveCountersReady (false),
  m_liveCounterRxId (0),
  m_liveCounterDropId (1),
  m_liveCounterProbId (2),
  m_liveCounterEnergyId (3)

{
  init ();
}

AnimatorMode::~AnimatorMode ()
{
  cleanupLiveSockets ();
  clearLiveOverlayItems ();
}

void
AnimatorMode::init ()
{
  m_state = APP_INIT;
  initControls ();
  initPropertyBrowser ();
  initToolbars ();
  m_mainSplitter = new QSplitter;
  m_mainSplitter->addWidget (m_verticalToolbar);
  m_mainSplitter->addWidget (AnimatorView::getInstance ());
  m_mainSplitter->addWidget (AnimPropertyBroswer::getInstance ());


  m_vLayout = new QVBoxLayout;
  m_vLayout->setSpacing (0);
  m_vLayout->addWidget (m_topToolBar);
  m_vLayout->addWidget (m_mainSplitter);
  m_vLayout->addWidget (m_bottomToolbar);

  m_centralWidget = new QWidget;
  m_centralWidget->setLayout (m_vLayout);
  setWindowTitle ("NetAnim");
  setControlDefaults ();
  m_state = APP_START;
  m_verticalToolbar->adjustSize ();
}

AnimatorMode *
AnimatorMode::getInstance ()
{
  if (!pAnimatorMode)
    {
      pAnimatorMode = new AnimatorMode;
    }
  return pAnimatorMode;
}

void
AnimatorMode::openPropertyBroswer ()
{
  m_showPropertiesButton->setChecked (true);
  showPropertiesSlot ();
}

void
AnimatorMode::start ()
{
  //clickTraceFileOpenSlot ();

}

void
AnimatorMode::setFocus (bool focus)
{
  //focus?qDebug (QString ("Animator Focus")):qDebug (QString ("Animator lost Focus"));
  Q_UNUSED (focus);
}

void
AnimatorMode::setControlDefaults ()
{
  // Top Horizontal toolbar

  initUpdateRate ();
  m_gridButton->setChecked (false);
  showGridLinesSlot ();
  showBatteryCapacitySlot ();
  m_gridLinesSpinBox->setValue (GRID_LINES_DEFAULT);
  m_nodeSizeComboBox->setCurrentIndex (NODE_SIZE_DEFAULT);
  m_showNodeIdButton->setChecked (true);
  m_showNodeSysIdButton->setChecked (false);
  showNodeIdSlot ();
  m_showPropertiesButton->setChecked (false);
  showPropertiesSlot ();

  // Vertical toolbar

  m_showMetaButton->setChecked (true);
  showMetaSlot ();
  m_showWirelessCirclesButton->setChecked (true);
  showWirelessCirclesSlot ();


  // Bottom toolbar/Status bar

  m_parseProgressBar->setVisible (false);


  // Scene elements if any

  AnimatorScene::getInstance ()->setSceneInfoText ("Please select an XML trace file using the file load button on the top-left corner", true);


  enableAllToolButtons (false);
  m_fileOpenButton->setEnabled (true);

}


void
AnimatorMode::setToolButtonVector ()
{
  m_toolButtonVector.push_back (m_pauseAtEdit);
  m_toolButtonVector.push_back (m_playButton);
  m_toolButtonVector.push_back (m_updateRateSlider);
  m_toolButtonVector.push_back (m_fastRateLabel);
  m_toolButtonVector.push_back (m_slowRateLabel);
  m_toolButtonVector.push_back (m_gridButton);
  m_toolButtonVector.push_back (m_gridLinesLabel);
  m_toolButtonVector.push_back (m_gridLinesSpinBox);
  m_toolButtonVector.push_back (m_zoomInButton);
  m_toolButtonVector.push_back (m_zoomOutButton);
  m_toolButtonVector.push_back (m_nodeSizeLabel);
  m_toolButtonVector.push_back (m_nodeSizeComboBox);
  m_toolButtonVector.push_back (m_showNodeIdButton);
  m_toolButtonVector.push_back (m_qLcdNumber);
  m_toolButtonVector.push_back (m_blockPacketsButton);
  m_toolButtonVector.push_back (m_resetButton);
  m_toolButtonVector.push_back (m_showIpButton);
  m_toolButtonVector.push_back (m_showMacButton);
  m_toolButtonVector.push_back (m_simulationTimeSlider);
  m_toolButtonVector.push_back (m_showRoutePathButton);
  m_toolButtonVector.push_back (m_showPropertiesButton);
  m_toolButtonVector.push_back (m_stepButton);
}

void
AnimatorMode::setBottomToolbarWidgets ()
{
  m_bottomToolbar->addWidget (m_bottomStatusLabel);
  m_bottomToolbar->addWidget (m_parseProgressBar);
}

void
AnimatorMode::setVerticalToolbarWidgets ()
{
  m_verticalToolbar->addWidget (m_stepButton);
  m_verticalToolbar->addWidget (m_zoomInButton);
  m_verticalToolbar->addWidget (m_zoomOutButton);
  m_verticalToolbar->addSeparator ();
  m_verticalToolbar->addWidget (m_showNodeIdButton);
  m_verticalToolbar->addWidget (m_showNodeSysIdButton);
  m_verticalToolbar->addSeparator ();
  m_verticalToolbar->addWidget (m_showWirelessCirclesButton);
  m_verticalToolbar->addSeparator ();
  m_verticalToolbar->addWidget (m_blockPacketsButton);
  m_verticalToolbar->addWidget (m_resetButton);
  m_verticalToolbar->addWidget (m_showMetaButton);
  m_verticalToolbar->addWidget (m_showPropertiesButton);
  m_verticalToolbar->addWidget (m_batteryCapacityButton);
  m_verticalToolbar->addWidget (m_mousePositionButton);
}

void
AnimatorMode::setTopToolbarWidgets ()
{
  m_topToolBar->addWidget (m_fileOpenButton);
  m_topToolBar->addWidget (m_reloadFileButton);
  m_topToolBar->addSeparator ();
  m_topToolBar->addWidget (m_playButton);
  m_topToolBar->addWidget (m_pauseAtLabel);
  m_topToolBar->addWidget (m_pauseAtEdit);
  m_topToolBar->addSeparator ();
  m_topToolBar->addWidget (m_fastRateLabel);
  m_topToolBar->addWidget (m_updateRateSlider);
  m_topToolBar->addWidget (m_slowRateLabel);
  m_topToolBar->addSeparator ();
  m_topToolBar->addWidget (m_timelineSliderLabel);
  m_topToolBar->addWidget (m_simulationTimeSlider);
  m_topToolBar->addWidget (m_qLcdNumber);
  m_topToolBar->addSeparator ();
  m_topToolBar->addWidget (m_gridButton);
  m_topToolBar->addWidget (m_gridLinesLabel);
  m_topToolBar->addWidget (m_gridLinesSpinBox);
  m_topToolBar->addSeparator ();
  m_topToolBar->addWidget (m_nodeSizeLabel);
  m_topToolBar->addWidget (m_nodeSizeComboBox);
  m_topToolBar->addSeparator ();
  m_topToolBar->addWidget (m_showIpButton);
  m_topToolBar->addWidget (m_showMacButton);
  //m_topToolBar->addWidget (m_showRoutePathButton);
  m_topToolBar->addWidget (m_testButton);
}



void
AnimatorMode::initPropertyBrowser ()
{
  //m_propertyBrowser = new QtTreePropertyBrowser;
}

void
AnimatorMode::initControls ()
{
  initLabels ();
  m_fileOpenButton = new QToolButton;
  m_fileOpenButton->setToolTip ("Open XML trace file");
  m_fileOpenButton->setIcon (QIcon (":/resources/animator_fileopen.svg"));
  connect(m_fileOpenButton, &QToolButton::clicked, this, &AnimatorMode::clickTraceFileOpenSlot);


  m_reloadFileButton = new QToolButton;
  m_reloadFileButton->setToolTip ("Reload a file with the same file name as the previous XML");
  m_reloadFileButton->setIcon (QIcon (":/resources/animator_reload.svg"));
  connect(m_reloadFileButton, &QToolButton::clicked, this, &AnimatorMode::reloadFileSlot);


  m_zoomInButton = new QToolButton;
  m_zoomInButton->setToolTip ("Zoom in");
  m_zoomInButton->setIcon (QIcon (":/resources/animator_zoomin.svg"));
  connect(m_zoomInButton, &QToolButton::clicked, this, &AnimatorMode::clickZoomInSlot);


  m_zoomOutButton = new QToolButton;
  m_zoomOutButton->setToolTip ("Zoom out");
  m_zoomOutButton->setIcon (QIcon (":/resources/animator_zoomout.svg"));
  connect(m_zoomOutButton, &QToolButton::clicked, this, &AnimatorMode::clickZoomOutSlot);


  m_gridButton = new QToolButton;
  m_gridButton->setIcon (QIcon (":/resources/animator_grid.svg"));
  m_gridButton->setCheckable (true);
  connect(m_gridButton, &QToolButton::clicked, this, &AnimatorMode::showGridLinesSlot);

  m_gridLinesSpinBox = new QSpinBox;
  m_gridLinesSpinBox->setToolTip ("Set the number of grid lines");
  //m_gridLinesSpinBox->setRange (GRID_LINES_LOW, GRID_LINES_HIGH);
  //m_gridLinesSpinBox->setSingleStep (GRID_LINES_STEP);
  m_gridLinesSpinBox->setRange (GRID_LINES_LOW, GRID_LINES_HIGH);
  m_gridLinesSpinBox->setSingleStep (GRID_LINES_STEP);
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
  connect(m_gridLinesSpinBox, &QSpinBox::valueChanged, this, &AnimatorMode::updateGridLinesSlot);
#else
  connect(m_gridLinesSpinBox, QOverload<int>::of(&QSpinBox::valueChanged), this, &AnimatorMode::updateGridLinesSlot);
#endif

  m_nodeSizeComboBox = new QComboBox;
  m_nodeSizeComboBox->setToolTip ("Node Size");
  QStringList nodeSizes;

  nodeSizes << "0.1"
            << "0.2"
            << "0.4"
            << "0.5"
            << "0.6"
            << "0.8"
            << "1"
            << "2"
            << "3"
            << "4"
            << "5"
            << "6"
            << "9"
            << "10"
            << "20";
  m_nodeSizeComboBox->addItems (nodeSizes);
#if QT_VERSION >= QT_VERSION_CHECK(6, 0, 0)
  connect(m_nodeSizeComboBox, &QComboBox::currentIndexChanged, this, &AnimatorMode::updateNodeSizeSlot);
#else
  connect(m_nodeSizeComboBox, QOverload<int>::of(&QComboBox::currentIndexChanged), this, &AnimatorMode::updateNodeSizeSlot);
#endif

  m_testButton = new QToolButton;
  m_testButton->setText ("T");
  connect(m_testButton, &QToolButton::clicked, this, &AnimatorMode::testSlot);

  m_showIpButton = new QToolButton;
  m_showIpButton->setText ("IP");
  m_showIpButton->setToolTip ("Show IPv4 Addresses");
  m_showIpButton->setCheckable (true);
  connect(m_showIpButton, &QToolButton::clicked, this, &AnimatorMode::showIpSlot);

  m_showMacButton = new QToolButton;
  m_showMacButton->setText ("MAC");
  m_showMacButton->setToolTip ("Show Mac Addresses");
  m_showMacButton->setCheckable (true);
  connect(m_showMacButton, &QToolButton::clicked, this, &AnimatorMode::showMacSlot);

  m_showRoutePathButton = new QToolButton;
  m_showRoutePathButton->setText ("Route-Path");
  m_showRoutePathButton->setToolTip ("Show Route Paths. [EXPERIMENTAL]");
  m_showRoutePathButton->setCheckable (true);
  connect(m_showRoutePathButton, &QToolButton::clicked, this, &AnimatorMode::showRoutePathSlot);


  m_showNodeIdButton = new QToolButton;
  m_showNodeIdButton->setIcon (QIcon (":/resources/animator_nodeid.svg"));
  m_showNodeIdButton->setToolTip ("Show Node Id");
  m_showNodeIdButton->setCheckable (true);
  connect(m_showNodeIdButton, &QToolButton::clicked, this, &AnimatorMode::showNodeIdSlot);

  m_showNodeSysIdButton = new QToolButton;
  m_showNodeSysIdButton->setIcon (QIcon (":/resources/animator_nodesysid.svg"));
  m_showNodeSysIdButton->setToolTip ("Show Node System Id");
  m_showNodeSysIdButton->setCheckable (true);
  connect(m_showNodeSysIdButton, &QToolButton::clicked, this, &AnimatorMode::showNodeSysIdSlot);


  m_showPropertiesButton = new QToolButton;
  m_showPropertiesButton->setText ("Pr");
  m_showPropertiesButton->setToolTip ("Show Properties Tree");
  m_showPropertiesButton->setCheckable (true);
  m_showPropertiesButton->setIcon (QIcon (":/resources/animator_packetstats.svg"));
  connect(m_showPropertiesButton, &QToolButton::clicked, this, &AnimatorMode::showPropertiesSlot);


  m_batteryCapacityButton = new QToolButton ();
  m_batteryCapacityButton->setCheckable (true);
  m_batteryCapacityButton->setIcon (QIcon (":/resources/battery_icon_4.png"));
  connect(m_batteryCapacityButton, &QToolButton::clicked, this, &AnimatorMode::showBatteryCapacitySlot);

  m_playButton = new QToolButton;
  m_playButton->setIcon (QIcon (":/resources/animator_play.svg"));
  m_playButton->setToolTip ("Play Animation");
  connect(m_playButton, &QToolButton::clicked, this, &AnimatorMode::clickPlaySlot);


  m_pauseAtEdit = new QLineEdit;
  m_pauseAtEdit->setText (QString::number (65535));
  QDoubleValidator * doubleValidator = new QDoubleValidator (0);
  m_pauseAtEdit->setValidator (doubleValidator);
  m_pauseAtEdit->setToolTip ("Pause Simulation At Time");
  m_pauseAtEdit->setMaximumWidth (PAUSE_AT_EDIT_WITH);
  connect(m_pauseAtEdit, &QLineEdit::editingFinished, this, &AnimatorMode::pauseAtTimeSlot);

  m_updateRateSlider = new QSlider (Qt::Horizontal);
  m_updateRateSlider->setToolTip ("Animation update interval");
  m_updateRateSlider->setSizePolicy (QSizePolicy::Fixed, QSizePolicy::Fixed);
  connect(m_updateRateSlider, &QSlider::valueChanged, this, &AnimatorMode::updateUpdateRateSlot);
  //m_updateRateSlider->setRange (0, UPDATE_RATE_SLIDER_MAX);
  m_updateRateSlider->setRange (0, UPDATE_RATE_SLIDER_MAX);

  m_simulationTimeSlider = new QSlider (Qt::Horizontal);
  m_simulationTimeSlider->setToolTip ("Set Simulation Time");
  m_simulationTimeSlider->setSizePolicy (QSizePolicy::Fixed, QSizePolicy::Fixed);
  connect(m_simulationTimeSlider, &QSlider::valueChanged, this, qOverload<int>(&AnimatorMode::updateTimelineSlot));
  //connect(m_simulationTimeSlider, &QSlider::sliderReleased, this, &AnimatorMode::updateTimelineSlot);
  //connect(m_simulationTimeSlider, &QSlider::sliderPressed, this, &AnimatorMode::simulationSliderPressedSlot);
  m_simulationTimeSlider->setMinimumWidth (SIMULATION_TIME_SLIDER_WIDTH);
  m_simulationTimeSlider->setTickPosition (QSlider::TicksBothSides);



  m_qLcdNumber = new QLCDNumber;
  m_qLcdNumber->setAutoFillBackground (true);
  m_qLcdNumber->setToolTip ("Current simulation time");
  m_qLcdNumber->setStyleSheet ("QLCDNumber {background:black; color: black;}");
  m_qLcdNumber->setDigitCount (10);

  m_showWirelessCirclesButton = new QToolButton;
  m_showWirelessCirclesButton->setIcon (QIcon (":/resources/animator_wirelesscircles.svg"));
  m_showWirelessCirclesButton->setToolTip ("Toggle Show Wireless Circles Animation");
  m_showWirelessCirclesButton->setCheckable (true);
  connect(m_showWirelessCirclesButton, &QToolButton::clicked, this, &AnimatorMode::showWirelessCirclesSlot);


  m_blockPacketsButton = new QToolButton;
  m_blockPacketsButton->setIcon (QIcon (":/resources/animator_showpackets.svg"));
  m_blockPacketsButton->setToolTip ("Show packets");
  connect(m_blockPacketsButton, &QToolButton::clicked, this, &AnimatorMode::showPacketSlot);
  m_blockPacketsButton->setCheckable (true);

  m_resetButton = new QToolButton;
  m_resetButton->setText ("R");
  m_resetButton->setToolTip ("Reset Simulation to start");
  connect(m_resetButton, &QToolButton::clicked, this, &AnimatorMode::clickResetSlot);

  m_showMetaButton = new QToolButton;
  m_showMetaButton->setText ("M");
  m_showMetaButton->setCheckable (true);
  m_showMetaButton->setToolTip ("Show Packet meta data");
  connect(m_showMetaButton, &QToolButton::clicked, this, &AnimatorMode::showMetaSlot);


  m_stepButton = new QToolButton;
  m_stepButton->setToolTip ("Step through the simulation");
  m_stepButton->setIcon (QIcon (":/resources/animator_step.svg"));
  connect(m_stepButton, &QToolButton::clicked, this, &AnimatorMode::stepSlot);

  m_mousePositionButton = new QToolButton;
  m_mousePositionButton->setToolTip ("Show Mouse Position");
  m_mousePositionButton->setIcon (QIcon (":/resources/animator_mouseposition.png"));
  m_mousePositionButton->setCheckable (true);
  connect(m_mousePositionButton, &QToolButton::clicked, this, &AnimatorMode::enableMousePositionSlot);

  m_parseProgressBar = new QProgressBar;
  //m_animationGroup  = new QParallelAnimationGroup;

  setLabelStyleSheet ();
}

void
AnimatorMode::initLabels ()
{
  m_gridLinesLabel = new QLabel ("Lines");
  m_nodeSizeLabel = new QLabel ("Node Size");
  m_fastRateLabel = new QLabel ("fast");
  m_fastRateLabel->setSizePolicy (QSizePolicy::Fixed, QSizePolicy::Fixed);
  m_fastRateLabel->setFixedWidth (UPDATE_RATE_LABEL_WIDTH);
  m_slowRateLabel = new QLabel ("slow");
  m_slowRateLabel->setSizePolicy (QSizePolicy::Fixed, QSizePolicy::Fixed);
  m_slowRateLabel->setFixedWidth (UPDATE_RATE_LABEL_WIDTH);
  m_timelineSliderLabel = new QLabel ("Sim time");
  m_timelineSliderLabel->setToolTip ("Set current time");
  m_bottomStatusLabel = new QLabel;
  m_pauseAtLabel = new QLabel ("Pause At");
  m_pauseAtLabel->setSizePolicy (QSizePolicy::Fixed, QSizePolicy::Fixed);

}

void
AnimatorMode::initToolbars ()
{
  m_topToolBar = new QToolBar;
  m_verticalToolbar = new QToolBar;
  m_bottomToolbar = new QToolBar;

  QSize iconSize (ICON_WIDTH_DEFAULT, ICON_HEIGHT_DEFAULT);
  m_topToolBar->setIconSize (iconSize);
  m_verticalToolbar->setIconSize (iconSize);
  m_verticalToolbar->setOrientation (Qt::Vertical);
  m_verticalToolbar->setFixedWidth (VERTICAL_TOOLBAR_WIDTH_DEFAULT);

  setTopToolbarWidgets ();
  setVerticalToolbarWidgets ();
  setBottomToolbarWidgets ();
  setToolButtonVector ();
}

QWidget *
AnimatorMode::getCentralWidget ()
{
  return m_centralWidget;
}

void
AnimatorMode::setLabelStyleSheet ()
{
  QString labelStyleSheet = "QLabel {color: black; font: 10px}";
  m_nodeSizeLabel->setStyleSheet (labelStyleSheet);
  m_gridLinesLabel->setStyleSheet (labelStyleSheet);
  m_fastRateLabel->setStyleSheet (labelStyleSheet);
  m_slowRateLabel->setStyleSheet (labelStyleSheet);
  m_timelineSliderLabel->setStyleSheet (labelStyleSheet);
  m_pauseAtLabel->setStyleSheet (labelStyleSheet);

}

void
AnimatorMode::enableAllToolButtons (bool show)
{
  for (int i = 0; i < m_toolButtonVector.size (); ++i)
    {
      m_toolButtonVector[i]->setEnabled (show);
    }
}

QString
AnimatorMode::getTabName ()
{
  return "Animator";
}

void
AnimatorMode::systemReset ()
{
  clearLiveOverlayItems ();
  m_pauseAtTime = 65535;
  m_backgroundExists = false;
  m_state = SYSTEM_RESET_IN_PROGRESS;
  clickResetSlot ();
  purgeWiredPackets (true);
  purgeWirelessPackets ();
  setControlDefaults ();
  AnimatorView::getInstance ()->systemReset ();
  AnimatorScene::getInstance ()->systemReset ();
  AnimPropertyBroswer::getInstance ()->systemReset ();
  AnimNodeMgr::getInstance ()->systemReset ();
  for (TimeValue<AnimEvent *>::TimeValue_t::const_iterator i = m_events.Begin ();
      i != m_events.End ();
      ++i)
    {
      delete i->second;
    }
  m_events.systemReset ();
  m_state = SYSTEM_RESET_COMPLETE;
}

void
AnimatorMode::initUpdateRate ()
{
  m_updateRates[0]  = 0.000001;
  m_updateRates[1]  = 0.000002;
  m_updateRates[2]  = 0.000004;
  m_updateRates[3]  = 0.000008;
  m_updateRates[4]  = 0.000016;
  m_updateRates[5]  = 0.000032;
  m_updateRates[6]  = 0.000064;
  m_updateRates[7]  = 0.000125;
  m_updateRates[8]  = 0.000250;
  m_updateRates[9]  = 0.000500;
  m_updateRates[10] = 0.001000;
  m_updateRates[11] = 0.002000;
  m_updateRates[12] = 0.004000;
  m_updateRates[13] = 0.008000;
  m_updateRates[14] = 0.016000;
  m_updateRates[15] = 0.032000;
  m_updateRates[16] = 0.064000;
  m_updateRates[17] = 0.125000;
  m_updateRates[18] = 0.250000;
  m_updateRates[19] = 0.500000;
  m_updateRates[20] = 1.000000;
  m_updateRates[21] = 2.000000;

  m_updateRateSlider->setValue (UPDATE_RATE_SLIDER_DEFAULT);
  if (m_updateRateTimer)
    {
      delete m_updateRateTimer;
    }
  m_updateRateTimer = new QTimer (this);
  //m_updateRateTimer->setInterval (m_updateRates[UPDATE_RATE_SLIDER_DEFAULT] * 1000);
  m_updateRateTimer->setInterval (m_updateRates[UPDATE_RATE_SLIDER_DEFAULT] * 1000);
  connect(m_updateRateTimer, &QTimer::timeout, this, &AnimatorMode::updateRateTimeoutSlot);
}

qreal
AnimatorMode::nodeSizeStringToValue (QString nodeSize)
{
  if (nodeSize == "0.1")
    return 0.1;
  if (nodeSize == "0.2")
    return 0.2;
  if (nodeSize == "0.4")
    return 0.4;
  if (nodeSize == "0.5")
    return 0.5;
  if (nodeSize == "0.6")
    return 0.6;
  if (nodeSize == "0.8")
    return 0.8;
  if (nodeSize == "1")
    return 1;
  if (nodeSize == "2")
    return 2;
  if (nodeSize == "3")
    return 3;
  if (nodeSize == "4")
    return 4;
  if (nodeSize == "5")
    return 5;
  if (nodeSize == "6")
    return 6;
  if (nodeSize == "9")
    return 9;
  if (nodeSize == "10")
    return 10;
  if (nodeSize == "20")
    return 20;
  return 1;
}


void
AnimatorMode::externalPauseEvent ()
{
  if (m_state != PLAYING)
    {
      return;
    }
  if (m_playButton->isEnabled ())
    {
      clickPlaySlot ();
    }
}

void
AnimatorMode::showTransientDialog (bool show, QString msg)
{
  if (m_transientDialog)
    {
      delete m_transientDialog;
      m_transientDialog = 0;
    }
  if (!show)
    return;
  m_transientDialog = new QDialog (this);
  m_transientDialog->setWindowTitle ("Please Wait");
  QVBoxLayout * vboxLayout = new QVBoxLayout;
  vboxLayout->addWidget (new QLabel (msg));
  m_transientDialog->setLayout (vboxLayout);
  if (show)
    {
      m_transientDialog->show ();
      m_transientDialog->raise ();
      m_transientDialog->activateWindow ();
    }
}
void
AnimatorMode::showParsingXmlDialog (bool show)
{
  if (!m_parsingXMLDialog)
    {
      m_parsingXMLDialog = new QDialog (this);
      m_parsingXMLDialog->setWindowTitle ("Parsing XML trace file");
      QVBoxLayout * vboxLayout = new QVBoxLayout;
      vboxLayout->addWidget (new QLabel ("Please Wait.Parsing XML trace file"));
      m_parsingXMLDialog->setLayout (vboxLayout);
    }
  if (show)
    {
      m_parsingXMLDialog->show ();
      m_parsingXMLDialog->raise ();
      m_parsingXMLDialog->activateWindow ();
    }
  else
    {
      m_parsingXMLDialog->hide ();
    }
}

void
AnimatorMode::fastForward (qreal t)
{
  AnimatorModeState_t currentState = m_state;
  bool simTimeSliderEnabled = m_simulationTimeSlider->isEnabled ();
  m_simulationTimeSlider->setEnabled (false);
  externalPauseEvent ();
  showTransientDialog (true, "Please Wait. Parsing all events");
  m_playButton->setEnabled (false);
  //AnimatorScene::getInstance ()->invalidate ();
  while (m_currentTime <t)
    {
      if (m_state == SIMULATION_COMPLETE)
        break;
      //NS_LOG_DEBUG ("Fast Forwarding dispatch");
      dispatchEvents ();
    }
  m_fastForwarding = false;
  m_playButton->setEnabled (true);
  showTransientDialog (false);
  if (currentState == PLAYING)
    {
      clickPlaySlot ();
    }
  m_simulationTimeSlider->setEnabled (simTimeSliderEnabled);
\
}


void
AnimatorMode::reset ()
{
  purgeWiredPackets ();
  purgeWirelessPackets ();
  m_updateRateTimer->stop ();
  m_events.rewind ();
  m_events.setCurrentTime (0);
  m_currentTime = 0;
}

void
AnimatorMode::setCurrentTime (qreal currentTime)
{
  //NS_LOG_DEBUG ("Setting current time:" << currentTime);
  m_simulationTimeSlider->setValue (currentTime);

  m_qLcdNumber->display (currentTime);
  fflush (stdout);
  if (currentTime < m_currentTime)
    reset ();
  //NS_LOG_DEBUG ("Events:" << m_events.toString());
  fastForward (currentTime);
  if (m_playing)
    m_updateRateTimer->start ();
  m_simulationTimeSlider->setValue (currentTime);
  m_events.setCurrentTime (currentTime);
  m_currentTime = currentTime;

}

TimeValue<AnimEvent*>*
AnimatorMode::getEvents ()
{
  return &m_events;
}


qreal
AnimatorMode::getFirstPacketTime ()
{
  return m_firstPacketEventTime;
}

qreal
AnimatorMode::getThousandthPacketTime ()
{
  return m_thousandthPacketTime;
}

qreal
AnimatorMode::getLastPacketEventTime ()
{
  return m_lastPacketEventTime;
}

void
AnimatorMode::setProgressBarRange (uint64_t rxCount)
{
  m_parseProgressBar->setMaximum (rxCount);
  m_parseProgressBar->setVisible (true);
}

void
AnimatorMode::setMaxSimulationTime (double maxTime)
{
  m_parsedMaxSimulationTime = maxTime;
  m_simulationTimeSlider->setRange (0, m_parsedMaxSimulationTime);
  m_simulationTimeSlider->setTickInterval (1);
}

void
AnimatorMode::addAnimEvent (qreal t, AnimEvent * event)
{
  m_events.add (t, event);
}

bool
AnimatorMode::parseXMLTraceFile (QString traceFileName)
{
 // NS_LOG_DEBUG ("parsing File:" << traceFileName.toAscii ().data ());
  m_rxCount = 0;
  Animxmlparser parser (traceFileName);
  if (!parser.isFileValid ())
    {
      showPopup ("Trace file is invalid");
      m_fileOpenButton->setEnabled (true);
      return false;
    }
  preParse ();
  showParsingXmlDialog (true);
  parser.doParse ();
  m_rxCount = parser.getRxCount ();
  setProgressBarRange (m_rxCount);
  m_lastPacketEventTime = parser.getLastPacketEventTime ();
  m_thousandthPacketTime = parser.getThousandthPacketTime ();
  m_firstPacketEventTime = parser.getFirstPacketTime ();
  m_minPoint = parser.getMinPoint ();
  m_maxPoint = parser.getMaxPoint ();
  showParsingXmlDialog (false);
  setMaxSimulationTime (parser.getMaxSimulationTime ());
  AnimatorScene::getInstance ()->setSimulationBoundaries (m_minPoint, m_maxPoint);
  if (m_backgroundExists)
    {
      AnimatorScene::getInstance ()->setBackgroundImage (m_backgroundImageProperties.fileName,
                                                         m_backgroundImageProperties.x,
                                                         m_backgroundImageProperties.y,
                                                         m_backgroundImageProperties.scaleX,
                                                         m_backgroundImageProperties.scaleY,
                                                         m_backgroundImageProperties.opacity);
    }
  postParse ();

  return true;
}

void
AnimatorMode::preParse ()
{
  //AnimatorScene::getInstance ()->preParse ();
  //AnimatorScene::getInstance ()->preParse ();
}



void
AnimatorMode::postParse ()
{
  enableAllToolButtons (true);
  m_showNodeIdButton->setChecked (true);
  showNodeIdSlot ();
  m_gridButton->setChecked (true);
  showGridLinesSlot ();
  AnimatorView::getInstance ()->postParse ();
  //AnimatorScene::getInstance ()->postParse ();
  //AnimatorScene::getInstance ()->setNodeSize (nodeSizeStringToValue (m_nodeSizeComboBox->currentText ()));
  update ();
  m_bottomStatusLabel->setText ("Parsing complete:Click Play");
  m_parseProgressBar->reset ();

  //m_showMetaButton->setChecked (AnimPktMgr::getInstance ()->getMetaInfoSeen ());
  resetBackground ();

  dispatchEvents ();
  m_gridButton->setChecked (false);
  showGridLinesSlot ();
  m_gridButton->setChecked (true);
  showGridLinesSlot ();
  AnimatorView::getInstance ()->postParse ();
  AnimPropertyBroswer::getInstance ()->postParse ();

}

void
AnimatorMode::setVersion (double version)
{
  m_version = version;
}

qreal
AnimatorMode::getCurrentNodeSize ()
{
  return nodeSizeStringToValue (m_nodeSizeComboBox->currentText ());
}

QGraphicsPixmapItem *
AnimatorMode::getBackground ()
{
  //return m_background;
  return 0;
}

bool
AnimatorMode::keepAppResponsive ()
{
  if (m_appResponsiveTimer.elapsed () > APP_RESPONSIVE_INTERVAL)
    {
      QApplication::processEvents ();
      m_appResponsiveTimer.restart ();
      return true;
    }
  return false;
}

void
AnimatorMode::resetBackground ()
{
  /*if (!m_background)
      return;
  m_background->setZValue (-1000);
  m_background->setPos (0, 0);
  m_background->setFlags (QGraphicsItem::ItemIsMovable|QGraphicsItem::ItemIsSelectable);


  // Modify below as required
  m_background->scale (0.3, 0.3);
  m_background->scale (0.5, 1);*/
}

void
AnimatorMode::setParsingCount (uint64_t parsingCount)
{
  m_bottomStatusLabel->setText ("Parsing Count:" + QString::number (parsingCount) + "/" + QString::number (m_rxCount));
  m_parseProgressBar->setValue (parsingCount);
}

QPropertyAnimation *
AnimatorMode::getButtonAnimation (QToolButton * toolButton)
{
  QPropertyAnimation * propAnimation = new QPropertyAnimation (m_reloadFileButton, "geometry");

  QRectF currentRect = toolButton->geometry ();
  qreal width = currentRect.width ();
  QRectF expandedRect = QRectF (currentRect.left ()- width, currentRect.top () - width,
                               currentRect.right () + width, currentRect.bottom () + width);

  propAnimation->setStartValue (expandedRect);
  propAnimation->setEndValue (currentRect);
  propAnimation->setEasingCurve (QEasingCurve::OutInQuad);
  propAnimation->setDuration (2000);
  return propAnimation;

}

void
AnimatorMode::doSimulationCompleted ()
{
  m_updateRateTimer->stop ();
  m_playButton->setEnabled (false);
  m_simulationTimeSlider->setEnabled (false);
  QApplication::processEvents ();
  //clickResetSlot ();
  m_events.rewind ();
  //setCurrentTime (0);
  m_simulationTimeSlider->setEnabled (false);
  //NS_LOG_DEBUG ("Simulation Completed");
  m_bottomStatusLabel->setText ("Simulation Completed");

  m_buttonAnimationGroup = new QParallelAnimationGroup;
  //m_buttonAnimationGroup->addAnimation (getButtonAnimation (m_fileOpenButton));
  m_buttonAnimationGroup->addAnimation (getButtonAnimation (m_reloadFileButton));

  m_buttonAnimationGroup->start ();

  connect(m_buttonAnimationGroup,
          &QParallelAnimationGroup::finished,
          this,
          &AnimatorMode::buttonAnimationGroupFinishedSlot);

}
bool
AnimatorMode::checkSimulationCompleted ()
{
  return m_state == SIMULATION_COMPLETE;
}

void
AnimatorMode::timerCleanup ()
{
  m_updateRateTimer->stop ();
  setCurrentTime (0);
  m_qLcdNumber->display (0);
  fflush (stdout);
}

void
AnimatorMode::showPopup (QString msg)
{
  if (m_state == APP_INIT)
    {
      return;
    }
  QMessageBox msgBox;
  msgBox.setText (msg);
  msgBox.exec ();
}

void
AnimatorMode::showAnimatorView (bool show)
{
  if (m_state != APP_START)
    {
      enableAllToolButtons (show);
    }
  AnimatorView::getInstance ()->setVisible (show);
}

void
AnimatorMode::showPackets (bool show)
{
  m_blockPacketsButton->setChecked (!show);
  showPacketSlot ();
}


// Slots
void
AnimatorMode::showMetaSlot ()
{
  m_showPacketMetaInfo = m_showMetaButton->isChecked ();

}

void
AnimatorMode::showPacketSlot ()
{
  m_showPackets = !m_blockPacketsButton->isChecked ();
}


void
AnimatorMode::clickResetSlot ()
{
  timerCleanup ();
  m_playing = false;
  m_playButton->setIcon (QIcon (":/resources/animator_play.svg"));
  m_playButton->setToolTip ("Play Animation");
  m_playButton->setEnabled (true);
  //AnimatorScene::getInstance ()->purgeNodeTrajectories ();
  //AnimatorScene::getInstance ()->purgeAnimatedNodes ();
  AnimatorScene::getInstance ()->purgeAnimatedPackets ();
  setCurrentTime (0);

}

void
 AnimatorMode::showBatteryCapacitySlot()
 {
    if(m_batteryCapacityButton->isChecked ())
      {
        m_batteryCapacityButton->setToolTip("Don't show remaining capacity");
      }
    else
      {
        m_batteryCapacityButton->setToolTip("Show remaining capacity");
      }
    AnimNodeMgr::getInstance ()->showRemainingBatteryCapacity (m_batteryCapacityButton->isChecked ());
 }


void
AnimatorMode::updateTimelineSlot (int value)
{
  purgeWiredPackets ();
  purgeWirelessPackets ();

  //NS_LOG_DEBUG ("Updating Timeline:" << value);
  if (value == m_oldTimelineValue)
    return;
  m_oldTimelineValue = value;
  m_fastForwarding = true;
  setCurrentTime (value);
  if (m_showPropertiesButton->isChecked ())
    {
      AnimPropertyBroswer::getInstance ()->refresh ();
    }

}

void
AnimatorMode::simulationSliderPressedSlot ()
{
  //externalPauseEvent ();
}


void
AnimatorMode::updateTimelineSlot ()
{
  purgeWiredPackets ();
  purgeWirelessPackets ();
  int value = m_simulationTimeSlider->value ();
  //NS_LOG_DEBUG ("Updating Timeline:" << value);
  if (value == m_oldTimelineValue)
    return;
  m_oldTimelineValue = value;
  m_fastForwarding = true;
  setCurrentTime (value);
  if (m_showPropertiesButton->isChecked ())
    {
      AnimPropertyBroswer::getInstance ()->refresh ();
    }
}

void
AnimatorMode::showNodePositionStatsSlot ()
{

}

void
AnimatorMode::showPropertiesSlot ()
{
  if (m_showPropertiesButton->isChecked ())
    {
      externalPauseEvent ();
      m_mousePositionButton->setChecked (true);
      enableMousePositionSlot ();
    }
  AnimPropertyBroswer::getInstance ()->show (m_showPropertiesButton->isChecked ());

}

void
AnimatorMode::pauseAtTimeSlot ()
{
  m_pauseAtTime = m_pauseAtEdit->text ().toDouble ();
}


void
AnimatorMode::enableMousePositionSlot ()
{
  AnimatorScene::getInstance ()->enableMousePositionLabel (m_mousePositionButton->isChecked ());
}

void
AnimatorMode::stepSlot ()
{
  externalPauseEvent ();
  dispatchEvents ();
}

void
AnimatorMode::showRoutePathSlot ()
{
}

void
AnimatorMode::showPacketStatsSlot ()
{

}

void
AnimatorMode::showWirelessCirclesSlot ()
{
  m_showWiressCircles = m_showWirelessCirclesButton->isChecked ();
}

void
AnimatorMode::clickZoomInSlot ()
{
  AnimatorView::getInstance ()->setCurrentZoomFactor (++m_currentZoomFactor);

}

void
AnimatorMode::clickZoomOutSlot ()
{
  if (m_currentZoomFactor == 1)
    return;
  AnimatorView::getInstance ()->setCurrentZoomFactor (--m_currentZoomFactor);
}


void
AnimatorMode::setSimulationCompleted ()
{
  m_simulationCompleted = true;
  m_state = SIMULATION_COMPLETE;
  doSimulationCompleted ();

}

void
AnimatorMode::removeWiredPacket (AnimPacket *animPacket)
{
  m_wiredPacketsToAnimate.erase (animPacket);
  AnimatorScene::getInstance ()->removeWiredPacket (animPacket);
  //TODO
  //delete animPacket;
  animPacket = 0;
}


void
AnimatorMode::purgeWiredPackets (bool systemReset)
{
  for (std::map <AnimPacket *, AnimPacket *>::const_iterator i = m_wiredPacketsToAnimate.begin ();
       i != m_wiredPacketsToAnimate.end ();
       ++i)
    {
      AnimPacket * animPacket = i->first;
      if (!systemReset)
        AnimatorScene::getInstance ()->removeWiredPacket (animPacket);
      //delete animPacket;
      animPacket = 0;
    }
  m_wiredPacketsToAnimate.clear ();
}


void
AnimatorMode::purgeWirelessPackets ()
{
  AnimatorScene::getInstance ()->purgeWirelessPackets ();
  m_wirelessPacketsToAnimate.clear ();
  AnimatorScene::getInstance ()->invalidate ();
}


void
AnimatorMode::purgeAnimatedNodes ()
{

}

void
AnimatorMode::updateRateTimeoutSlot ()
{

  m_updateRateTimer->stop ();
  if (m_currentTime >= m_pauseAtTime)
    {
      externalPauseEvent ();
      m_pauseAtTimeTriggered = true;
      m_pauseAtTime = 65535;
      return;
    }
  if (m_state == SIMULATION_COMPLETE)
    return;
  if (m_playing)
    {
      dispatchEvents ();

      disconnect(m_simulationTimeSlider, &QSlider::valueChanged, this, qOverload<int>(&AnimatorMode::updateTimelineSlot));
      m_simulationTimeSlider->setValue (m_currentTime);
      connect(m_simulationTimeSlider, &QSlider::valueChanged, this, qOverload<int>(&AnimatorMode::updateTimelineSlot));
      m_qLcdNumber->display (m_currentTime);
      keepAppResponsive ();
      if (m_showPropertiesButton->isChecked ())
        {
          AnimPropertyBroswer::getInstance ()->refresh ();
        }
      m_updateRateTimer->start ();

    }
}

void
AnimatorMode::updateUpdateRateSlot (int value)
{
  m_currentUpdateRate = m_updateRates[value];
  if (m_updateRateTimer)
    {
      m_updateRateTimer->setInterval (m_currentUpdateRate * 1000);
    }
}


void
AnimatorMode::reloadFileSlot ()
{
  if (m_traceFileName == "")
    {
      showPopup ("FileName unknown");
      return;
    }

  StatsMode::getInstance ()->systemReset ();
  systemReset ();
  parseXMLTraceFile (m_traceFileName);
  StatsMode::getInstance ()->systemReset ();

  QApplication::processEvents ();
  AnimatorScene::getInstance ()->setSceneInfoText ("Please select an XML trace file using the file load button on the top-left corner", false);

}
void
AnimatorMode::clickTraceFileOpenSlot ()
{
  if (m_showPropertiesButton->isChecked ())
    {
      showPopup ("Please close the properties panel first");
      return;
    }
  StatsMode::getInstance ()->systemReset ();
  systemReset ();
  QFileDialog fileDialog;
  fileDialog.setFileMode (QFileDialog::ExistingFiles);

  QString traceFileName = "";
  m_traceFileName = "";
  if (fileDialog.exec ())
    {
      traceFileName = fileDialog.selectedFiles ().at (0);
      if (traceFileName != "")
        {
          m_traceFileName = traceFileName;
          if (parseXMLTraceFile (traceFileName))
            m_fileOpenButton->setEnabled (true);
        }
    }

  StatsMode::getInstance ()->systemReset ();
  QApplication::processEvents ();
  AnimatorScene::getInstance ()->setSceneInfoText ("Please select an XML trace file using the file load button on the top-left corner", false);

}


bool
AnimatorMode::loadTraceFile (QString traceFileName, bool autoPlay)
{
  if (traceFileName.isEmpty ())
    return false;
  if (m_showPropertiesButton->isChecked ())
    {
      m_showPropertiesButton->setChecked (false);
      showPropertiesSlot ();
    }
  StatsMode::getInstance ()->systemReset ();
  systemReset ();
  m_traceFileName = traceFileName;
  bool ok = parseXMLTraceFile (traceFileName);
  if (ok)
    {
      m_fileOpenButton->setEnabled (true);
    }
  StatsMode::getInstance ()->systemReset ();
  QApplication::processEvents ();
  AnimatorScene::getInstance ()->setSceneInfoText ("Please select an XML trace file using the file load button on the top-left corner", false);
  if (ok && autoPlay)
    {
      m_updateRateSlider->setValue (10);
      clickPlaySlot ();
    }
  return ok;
}

void
AnimatorMode::clickPlaySlot ()
{
  m_playing = !m_playing;
  if (m_playing)
    {
      if (m_pauseAtTimeTriggered)
        {
          m_pauseAtEdit->setText (QString::number (65535));
          m_pauseAtTimeTriggered = false;
        }
      if (m_state == SIMULATION_COMPLETE)
        {
          reset ();
        }
      m_state = PLAYING;
      m_bottomStatusLabel->setText ("Playing");
      if (m_simulationCompleted)
        {
          m_simulationCompleted = false;
        }
      m_appResponsiveTimer.restart ();
      m_playButton->setIcon (QIcon (":/resources/animator_pause.svg"));
      m_playButton->setToolTip ("Pause Animation");
      m_updateRateTimer->start ();

    }
  else
    {
      m_state = PAUSING;
      m_bottomStatusLabel->setText ("Not Playing");
      m_playButton->setIcon (QIcon (":/resources/animator_play.svg"));
      m_playButton->setToolTip ("Play Animation");
      m_updateRateTimer->stop ();
    }
}

void
AnimatorMode::dispatchEvents ()
{
  //NS_LOG_DEBUG ("Dispatch events");
  m_updateRateSlider->setEnabled (false);
  m_simulationTimeSlider->setEnabled (false);

  TimeValue<AnimEvent*>::TimeValueResult_t result;
  TimeValue<AnimEvent*>::TimeValueIteratorPair_t pp = m_events.getNext (result);
  //NS_LOG_DEBUG ("Now:" << pp.first->first);
  purgeWirelessPackets ();
  if (result == m_events.GOOD)
    {
      //setCurrentTime (pp.first->first);
      m_currentTime = pp.first->first;
      //if (m_currentTime > 0)
      //  {
      //    m_simulationTimeSlider->setEnabled (true);
      //  }
      m_qLcdNumber->display (m_currentTime);


      for (TimeValue<AnimEvent*>::TimeValue_t::const_iterator j = pp.first;
          j != pp.second;
          ++j)
        {
          //NS_LOG_DEBUG ("fbTx:" << j->first);
          AnimEvent * ev = j->second;

          switch (ev->m_type)
            {
            case AnimEvent::ADD_NODE_EVENT:
            {
              AnimNodeAddEvent * addEvent = static_cast<AnimNodeAddEvent *> (ev);
              AnimNode * animNode = 0;
              if (!m_fastForwarding)
                {
                  uint32_t nodeId = addEvent->m_nodeId;
                  if (!AnimNodeMgr::getInstance ()->getNode (nodeId))
                    {
                      animNode = AnimNodeMgr::getInstance ()->add (addEvent->m_nodeId,
                                            addEvent ->m_nodeSysId,
                                            addEvent->m_x,
                                            addEvent->m_y,
                                            addEvent->m_nodeDescription);
                      AnimatorScene::getInstance ()->addNode (animNode);
                    }
                  AnimatorView::getInstance ()->postParse ();
                }
              else
                {
                  animNode = AnimNodeMgr::getInstance ()->getNode (addEvent->m_nodeId);
                }
              if (animNode)
                {
                  setNodePos (animNode, addEvent->m_x, addEvent->m_y);
                }
              break;
            }
            case AnimEvent::CREATE_NODE_COUNTER_EVENT:
            {
              AnimCreateNodeCounterEvent * createEvent = static_cast<AnimCreateNodeCounterEvent *> (j->second);
              if (createEvent->m_counterType == AnimCreateNodeCounterEvent::DOUBLE_COUNTER)
                AnimNodeMgr::getInstance ()->addNodeCounterDouble (createEvent->m_counterId, createEvent->m_counterName);
              else if (createEvent->m_counterType == AnimCreateNodeCounterEvent::UINT32_COUNTER)
                AnimNodeMgr::getInstance ()->addNodeCounterUint32 (createEvent->m_counterId, createEvent->m_counterName);
              break;
            }
            case AnimEvent::IP_EVENT:
            {
              AnimIpEvent * ipEvent = static_cast<AnimIpEvent *> (j->second);
              for (QVector<QString>::const_iterator i = ipEvent->m_ipv4Addresses.begin ();
                   i != ipEvent->m_ipv4Addresses.end ();
                   ++i)
                {
                  AnimNodeMgr::getInstance ()->getNode (ipEvent->m_nodeId)->addIpv4Address (*i);
                }
              break;
            }
            case AnimEvent::IPV6_EVENT:
            {
              AnimIpv6Event * ipv6Event = static_cast<AnimIpv6Event *> (j->second);
              for (QVector<QString>::const_iterator i = ipv6Event->m_ipv6Addresses.begin ();
                 i != ipv6Event->m_ipv6Addresses.end ();
                 ++i)
                {
                  AnimNodeMgr::getInstance ()->getNode (ipv6Event->m_nodeId)->addIpv6Address (*i);
                }
              break;
            }
            case AnimEvent::UPDATE_NODE_COUNTER_EVENT:
            {
              AnimNodeCounterUpdateEvent * counterEvent = static_cast<AnimNodeCounterUpdateEvent*> (j->second);
              AnimNodeMgr::getInstance ()->updateNodeCounter (counterEvent->m_nodeId, counterEvent->m_counterId, counterEvent->m_counterValue);
              break;
            }
            case AnimEvent::PACKET_LBRX_EVENT:
            {
              AnimPacketLbRxEvent * packetEvent = static_cast<AnimPacketLbRxEvent *> (j->second);
              AnimPacket * animPacket = static_cast<AnimPacket *> (packetEvent->m_pkt);

              //NS_LOG_DEBUG ("Packet LbRX Event:" << packetEvent << " P:"<< animPacket );
              if (m_fastForwarding)
                {
                  packetEvent->m_valid = false;
                  break;
                }
              if (!packetEvent->m_valid)
                break;
              if (!animPacket)
                break;
              //NS_LOG_DEBUG ("PACKET_LBRX_EVENT Remove P:" << animPacket);

              AnimatorScene::getInstance ()->removeWiredPacket (animPacket);
              m_wiredPacketsToAnimate.erase (animPacket);
              delete animPacket;
              packetEvent->m_valid = false;
              break;

            }
            case AnimEvent::PACKET_FBTX_EVENT:
            {

              if (m_fastForwarding || !(m_showPackets))
                break;
              AnimPacketEvent * packetEvent = static_cast<AnimPacketEvent *> (j->second);
              AnimPacket * animPacket = AnimPacketMgr::getInstance ()->add (packetEvent->m_fromId,
                                        packetEvent->m_toId,
                                        packetEvent->m_fbTx,
                                        packetEvent->m_fbRx,
                                        packetEvent->m_lbTx,
                                        packetEvent->m_lbRx,
                                        packetEvent->m_isWPacket,
                                        packetEvent->m_metaInfo,
                                        m_showPacketMetaInfo,
                                        packetEvent->m_numSlots);
              if (!packetEvent->m_isWPacket)
                {

                  //NS_LOG_DEBUG ("Packet LbRX Scheduling:" << animLbRxEvent << " P:" << animPacket);


                  AnimatorScene::getInstance ()->addWiredPacket (animPacket);
                  animPacket->update (m_currentTime);
                  animPacket->setPos (animPacket->getHead ());
                  animPacket->setVisible (true);
                  m_wiredPacketsToAnimate[animPacket] = animPacket;
                  //NS_LOG_DEBUG ("Events:" << m_events.toString ().str ().c_str ());
                }
              else
                {
                  AnimatorScene::getInstance ()->addWirelessPacket (animPacket);
                  animPacket->update (m_currentTime);
                  animPacket->setVisible (true);
                  animPacket->setPos (animPacket->getHead ());
                  m_wirelessPacketsToAnimate[animPacket] = animPacket;
                  if (m_showWiressCircles)
                    {
                      qreal radius = animPacket->getRadius ();
                      QPointF topLeft = QPointF (animPacket->getFromPos ().x () - radius,
                                                 animPacket->getFromPos ().y () - radius);
                      QPointF bottomRight = QPointF (animPacket->getFromPos ().x () + radius,
                                                 animPacket->getFromPos ().y () + radius);
                      AnimatorScene::getInstance ()->addWirelessCircle (QRectF (topLeft, bottomRight));
                    }
                }
              break;

            }
            case AnimEvent::WIRED_PACKET_UPDATE_EVENT:
            {
              if (m_fastForwarding)
                  break;


              QVector <AnimPacket *> packetsToRemove;
              for (std::map <AnimPacket *, AnimPacket *>::iterator i = m_wiredPacketsToAnimate.begin ();
                   i != m_wiredPacketsToAnimate.end ();
                   ++i)
                {
                  AnimPacket * animPacket = 0;
                  animPacket = i->first;
                  if (m_currentTime > animPacket->getLastBitRx ())
                    {
                      packetsToRemove.push_back (animPacket);
                      continue;
                    }
                  animPacket->update (m_currentTime);
                  animPacket->setPos (animPacket->getHead ());
                  AnimatorScene::getInstance ()->update ();
                  //NS_LOG_DEBUG ("Updating");
                }

              for (QVector <AnimPacket *>::const_iterator i = packetsToRemove.begin ();
                   i != packetsToRemove.end ();
                   ++i)
                {
                  AnimPacket * animPacket = *i;
                  removeWiredPacket (animPacket);
                }
              break;
            }
            case AnimEvent::UPDATE_NODE_POS_EVENT:
            {
              //NS_LOG_DEBUG ("Node Update POs");
              AnimNodePositionUpdateEvent * ev = static_cast<AnimNodePositionUpdateEvent *> (j->second);
              AnimNode * animNode = AnimNodeMgr::getInstance ()->getNode (ev->m_nodeId);
              setNodePos (animNode, ev->m_x, ev->m_y);
              break;
            }
            case AnimEvent::UPDATE_NODE_COLOR_EVENT:
            {
              AnimNodeColorUpdateEvent * ev = static_cast<AnimNodeColorUpdateEvent *> (j->second);
              AnimNode * animNode = AnimNodeMgr::getInstance ()->getNode (ev->m_nodeId);
              animNode->setColor (ev->m_r, ev->m_g, ev->m_b);
              break;

            }
            case AnimEvent::UPDATE_NODE_DESCRIPTION_EVENT:
            {
              AnimNodeDescriptionUpdateEvent * ev = static_cast<AnimNodeDescriptionUpdateEvent *> (j->second);
              AnimNode * animNode = AnimNodeMgr::getInstance ()->getNode (ev->m_nodeId);
              animNode->setNodeDescription (ev->m_description);
              break;
            }
            case AnimEvent::UPDATE_NODE_SIZE_EVENT:
            {
              AnimNodeSizeUpdateEvent * ev = static_cast<AnimNodeSizeUpdateEvent *> (j->second);
              AnimNode * animNode = AnimNodeMgr::getInstance ()->getNode (ev->m_nodeId);
              setNodeSize (animNode, ev->m_width);
              break;
            }
            case AnimEvent::UPDATE_NODE_IMAGE_EVENT:
            {
              AnimNodeImageUpdateEvent * ev = static_cast<AnimNodeImageUpdateEvent *> (j->second);
              AnimNode * animNode = AnimNodeMgr::getInstance ()->getNode (ev->m_nodeId);
              setNodeResource (animNode, ev->m_resourceId);

              break;

            }
	    case AnimEvent::UPDATE_NODE_SYSID_EVENT:
	      {
		AnimNodeSysIdUpdateEvent * ev = static_cast<AnimNodeSysIdUpdateEvent *> (j->second);
		AnimNode * animNode = AnimNodeMgr::getInstance ()->getNode (ev->m_nodeId);
		setNodeSysId (animNode, ev->m_nodeSysId);

		break;
	      }
            case AnimEvent::ADD_LINK_EVENT:
            {

              AnimLinkAddEvent * ev = static_cast<AnimLinkAddEvent *> (j->second);
              AnimLink * animLink = 0;
              animLink = LinkManager::getInstance ()->getAnimLink (ev->m_fromNodeId, ev->m_toNodeId, ev->m_p2p);
              if (!animLink)
                {
                  animLink = LinkManager::getInstance ()->addLink (ev->m_fromNodeId, ev->m_toNodeId,
                                    ev->m_fromNodeDescription, ev->m_toNodeDescription,
                                    ev->m_linkDescription,
                                    ev->m_p2p);
                  AnimatorScene::getInstance ()->addLink (animLink);
                }
              break;

            }
            case AnimEvent::UPDATE_LINK_EVENT:
            {
              AnimLinkUpdateEvent * ev = static_cast<AnimLinkUpdateEvent *> (j->second);
              LinkManager::getInstance ()->updateLink (ev->m_fromNodeId, ev->m_toNodeId, ev->m_linkDescription);
              break;
            }


            } //switch
        } // for/while loop
      m_updateRateSlider->setEnabled (true);
      m_simulationTimeSlider->setEnabled (true);
    } // if result == good
  else
    {

      setSimulationCompleted ();
    }




}


void
AnimatorMode::buttonAnimationGroupFinishedSlot ()
{
  if (m_state == SIMULATION_COMPLETE)
    {
      m_buttonAnimationGroup->start ();
    }
  else
    {
      m_buttonAnimationGroup->deleteLater ();
    }

}

void
AnimatorMode::testSlot ()
{

}

BackgroudImageProperties_t
AnimatorMode::getBackgroundProperties ()
{
  QGraphicsPixmapItem * background = AnimatorScene::getInstance ()->getBackgroundImage ();
  BackgroudImageProperties_t prop = {"", 0, 0, 0, 0, 0};
  if (!background)
    return prop;
  prop.fileName = m_backgroundImageProperties.fileName;
  prop.x = background->pos ().x ();
  prop.y = background->pos ().y ();
  prop.scaleX = background->transform ().m11 ();
  prop.scaleY = background->transform ().m22 ();
  prop.opacity = background->opacity ();
  return prop;
}

void
AnimatorMode::setBackgroundImageProperties (BackgroudImageProperties_t prop)
{
  m_backgroundImageProperties = prop;
  m_backgroundExists = true;
}

void
AnimatorMode::setShowNodeTrajectory (AnimNode *animNode)
{
  AnimatorScene::getInstance ()->setShowNodeTrajectory (animNode);
}

void
AnimatorMode::setNodeResource (AnimNode *animNode, uint32_t resourceId)
{
  animNode->setResource (resourceId);
  LinkManager::getInstance ()->repairLinks (animNode->getNodeId ());
}

void
AnimatorMode::setNodeSize (AnimNode *animNode, qreal size)
{
  animNode->setSize (size, size);
  animNode->getDescription ()->setPos (animNode->sceneBoundingRect ().bottomRight ());
  LinkManager::getInstance ()->repairLinks (animNode->getNodeId ());

}

void
AnimatorMode::setNodePos (AnimNode *animNode, qreal x, qreal y)
{
  //NS_LOG_DEBUG ("SetNodePos:" << animNode->getNodeId ());
  animNode->setX (x);
  animNode->setY (y);
  animNode->setPos (x, y);
  animNode->getDescription ()->setPos (animNode->sceneBoundingRect ().bottomRight ());
  LinkManager::getInstance ()->repairLinks (animNode->getNodeId ());
}

void
AnimatorMode::setNodeSysId (AnimNode * animNode, uint32_t sysId)
{
  animNode->updateNodeSysId (sysId, animNode->isVisibleNodeSysId());
}

void
AnimatorMode::updateNodeSizeSlot (int index)
{
  QString value = m_nodeSizeComboBox->itemText(index);
  qreal size = nodeSizeStringToValue (value);
  AnimNodeMgr::getInstance ()->setSize (size, size);
  uint32_t nodeCount = AnimNodeMgr::getInstance ()->getCount ();
  for (uint32_t i = 0; i < nodeCount; ++i)
    {
      AnimNode * animNode = AnimNodeMgr::getInstance ()->getNode (i);
      setNodeSize (animNode, size);
    }

}

void
AnimatorMode::showNodeIdSlot ()
{
  AnimNodeMgr::getInstance ()->showNodeId (m_showNodeIdButton->isChecked ());
  if (m_showNodeIdButton->isChecked ())
    {
      m_showNodeIdButton->setToolTip ("Don't show Node Id");
    }
  else
    {
      m_showNodeIdButton->setToolTip ("Show Node Id");
    }
}

void
AnimatorMode::showNodeSysIdSlot ()
{
  AnimNodeMgr::getInstance ()->showNodeSysId (m_showNodeSysIdButton->isChecked ());
  if (m_showNodeSysIdButton->isChecked ())
    {
      m_showNodeSysIdButton->setToolTip ("Don't show Node System Id");
    }
  else
    {
      m_showNodeSysIdButton->setToolTip ("Show Node System Id");
    }
}

void
AnimatorMode::showIpSlot ()
{
  AnimatorScene::getInstance ()->setShowInterfaceTexts (m_showIpButton->isChecked (), m_showMacButton->isChecked ());

}

void
AnimatorMode::showMacSlot ()
{
  AnimatorScene::getInstance ()->setShowInterfaceTexts (m_showIpButton->isChecked (), m_showMacButton->isChecked ());

}

void
AnimatorMode::showGridLinesSlot ()
{

  if (m_gridButton->isChecked ())
    {
      AnimatorScene::getInstance ()->addGrid ();
      m_gridButton->setToolTip ("Turn OFF Grid");
    }
  else
    {
      AnimatorScene::getInstance ()->resetGrid ();
      m_gridButton->setToolTip ("Turn ON Grid");
    }
}



void
AnimatorMode::updateGridLinesSlot (int value)
{
  AnimatorScene::getInstance ()->setGridLinesCount (value);

}

void
AnimatorMode::clearLiveOverlayItems ()
{
  AnimatorScene * scene = AnimatorScene::getInstance ();
  for (int i = 0; i < m_liveBeamItems.size (); ++i)
    {
      QGraphicsLineItem * item = m_liveBeamItems[i];
      if (item)
        {
          if (item->scene () == scene)
            {
              scene->removeItem (item);
            }
          delete item;
        }
    }
  m_liveBeamItems.clear ();
}

void
AnimatorMode::cleanupLiveSockets ()
{
  if (m_liveReadNotifier)
    {
      m_liveReadNotifier->setEnabled (false);
      delete m_liveReadNotifier;
      m_liveReadNotifier = 0;
    }
  if (m_liveClientFd >= 0)
    {
      ::close (m_liveClientFd);
      m_liveClientFd = -1;
    }
  if (m_liveAcceptNotifier)
    {
      m_liveAcceptNotifier->setEnabled (false);
      delete m_liveAcceptNotifier;
      m_liveAcceptNotifier = 0;
    }
  if (m_liveListenFd >= 0)
    {
      ::close (m_liveListenFd);
      m_liveListenFd = -1;
    }
  m_liveReadBuffer.clear ();
}

bool
AnimatorMode::startLiveServer (uint16_t port)
{
  cleanupLiveSockets ();
  if (port == 0)
    return false;

  int fd = ::socket (AF_INET, SOCK_STREAM, 0);
  if (fd < 0)
    {
      m_bottomStatusLabel->setText ("Socket creation failed");
      return false;
    }

  int opt = 1;
  ::setsockopt (fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof (opt));
  int flags = ::fcntl (fd, F_GETFL, 0);
  if (flags >= 0)
    {
      ::fcntl (fd, F_SETFL, flags | O_NONBLOCK);
    }

  struct sockaddr_in addr;
  std::memset (&addr, 0, sizeof (addr));
  addr.sin_family = AF_INET;
  addr.sin_addr.s_addr = htonl (INADDR_LOOPBACK);
  addr.sin_port = htons (port);

  if (::bind (fd, reinterpret_cast<struct sockaddr *> (&addr), sizeof (addr)) < 0)
    {
      ::close (fd);
      m_bottomStatusLabel->setText ("Bind failed on port " + QString::number (port));
      return false;
    }

  if (::listen (fd, 4) < 0)
    {
      ::close (fd);
      m_bottomStatusLabel->setText ("Listen failed on port " + QString::number (port));
      return false;
    }

  m_liveListenFd = fd;
  m_livePort = port;
  m_liveMode = true;
  m_liveAcceptNotifier = new QSocketNotifier (m_liveListenFd, QSocketNotifier::Read, this);
  connect (m_liveAcceptNotifier, &QSocketNotifier::activated, this, &AnimatorMode::onLiveAcceptSlot);

  if (m_showPropertiesButton->isChecked ())
    {
      m_showPropertiesButton->setChecked (false);
      showPropertiesSlot ();
    }

  AnimatorScene::getInstance ()->setSceneInfoText (
      "Listening on 127.0.0.1:" + QString::number (port) + " (waiting for simulation...)",
      true);
  m_bottomStatusLabel->setText ("Listening on 127.0.0.1:" + QString::number (port));
  return true;
}

void
AnimatorMode::onLiveAcceptSlot ()
{
  if (m_liveListenFd < 0)
    return;

  while (true)
    {
      int clientFd = ::accept (m_liveListenFd, nullptr, nullptr);
      if (clientFd < 0)
        {
          if (errno == EAGAIN || errno == EWOULDBLOCK)
            break;
          break;
        }

      if (m_liveReadNotifier)
        {
          m_liveReadNotifier->setEnabled (false);
          delete m_liveReadNotifier;
          m_liveReadNotifier = 0;
        }
      if (m_liveClientFd >= 0)
        {
          ::close (m_liveClientFd);
          m_liveClientFd = -1;
        }
      m_liveReadBuffer.clear ();

      int flags = ::fcntl (clientFd, F_GETFL, 0);
      if (flags >= 0)
        {
          ::fcntl (clientFd, F_SETFL, flags | O_NONBLOCK);
        }

      m_liveClientFd = clientFd;
      m_liveReadNotifier = new QSocketNotifier (m_liveClientFd, QSocketNotifier::Read, this);
      connect (m_liveReadNotifier, &QSocketNotifier::activated, this, &AnimatorMode::onLiveReadSlot);
      m_bottomStatusLabel->setText ("Connected: stream port " + QString::number (m_livePort));
    }
}

void
AnimatorMode::onLiveReadSlot ()
{
  if (m_liveClientFd < 0)
    return;

  char buf[8192];
  bool closed = false;
  while (true)
    {
      ssize_t n = ::recv (m_liveClientFd, buf, sizeof (buf), 0);
      if (n > 0)
        {
          m_liveReadBuffer.append (buf, static_cast<int> (n));
        }
      else if (n == 0)
        {
          closed = true;
          break;
        }
      else
        {
          if (errno == EAGAIN || errno == EWOULDBLOCK)
            break;
          closed = true;
          break;
        }
    }

  int newlineIdx = -1;
  while ((newlineIdx = m_liveReadBuffer.indexOf ('\n')) >= 0)
    {
      QByteArray line = m_liveReadBuffer.left (newlineIdx).trimmed ();
      m_liveReadBuffer.remove (0, newlineIdx + 1);
      if (!line.isEmpty ())
        {
          handleLiveLine (line);
        }
    }

  if (closed)
    {
      QByteArray trailing = m_liveReadBuffer.trimmed ();
      m_liveReadBuffer.clear ();
      if (!trailing.isEmpty ())
        {
          handleLiveLine (trailing);
        }
      if (m_liveReadNotifier)
        {
          m_liveReadNotifier->setEnabled (false);
          delete m_liveReadNotifier;
          m_liveReadNotifier = 0;
        }
      ::close (m_liveClientFd);
      m_liveClientFd = -1;
    }
}

void
AnimatorMode::handleLiveLine (const QByteArray & line)
{
  QJsonParseError err;
  QJsonDocument doc = QJsonDocument::fromJson (line, &err);
  if (err.error != QJsonParseError::NoError || !doc.isObject ())
    return;

  QJsonObject obj = doc.object ();
  QString type = obj.value ("type").toString ();

  if (type == "init")
    {
      clearLiveOverlayItems ();
      StatsMode::getInstance ()->systemReset ();
      systemReset ();
      AnimatorScene::getInstance ()->setSceneInfoText ("", false);
      m_liveMode = true;

      AnimNodeMgr * mgr = AnimNodeMgr::getInstance ();
      mgr->addNodeCounterDouble (m_liveCounterRxId, "RX_pkts");
      mgr->addNodeCounterDouble (m_liveCounterDropId, "MAC_drops");
      mgr->addNodeCounterDouble (m_liveCounterProbId, "ML_prob");
      mgr->addNodeCounterDouble (m_liveCounterEnergyId, "Energy_J");
      m_liveCountersReady = true;

      double minX = obj.value ("min_x").toDouble (-50.0);
      double minY = obj.value ("min_y").toDouble (-50.0);
      double maxX = obj.value ("max_x").toDouble (50.0);
      double maxY = obj.value ("max_y").toDouble (50.0);
      double maxTime = obj.value ("max_time").toDouble (30.0);
      QString scenario = obj.value ("scenario").toString ("FANET Live");

      QJsonArray nodes = obj.value ("nodes").toArray ();
      for (int i = 0; i < nodes.size (); ++i)
        {
          QJsonObject n = nodes[i].toObject ();
          uint32_t id = static_cast<uint32_t> (n.value ("id").toInt (0));
          uint32_t sysId = static_cast<uint32_t> (n.value ("sys_id").toInt (0));
          double x = n.value ("x").toDouble (0.0);
          double y = n.value ("y").toDouble (0.0);
          double size = n.value ("size").toDouble (2.4);
          int r = n.value ("r").toInt (0);
          int g = n.value ("g").toInt (120);
          int b = n.value ("b").toInt (255);
          QString descr = n.value ("descr").toString ("Node-" + QString::number (id));
          QString ip = n.value ("ip").toString ();

          AnimNode * node = mgr->add (id, sysId, x, y, descr);
          AnimatorScene::getInstance ()->addNode (node);
          setNodePos (node, x, y);
          setNodeSize (node, size);
          node->setColor (static_cast<uint8_t> (r), static_cast<uint8_t> (g), static_cast<uint8_t> (b));
          node->setNodeDescription (descr);
          node->getDescription ()->setPos (node->sceneBoundingRect ().bottomRight ());
          mgr->addAPosition (id, 0.0, QPointF (x, y));
          if (!ip.isEmpty ())
            {
              mgr->addIpv4Address (id, ip);
            }
        }

      AnimatorScene::getInstance ()->setSimulationBoundaries (QPointF (minX, minY), QPointF (maxX, maxY));
      enableAllToolButtons (true);
      m_showNodeIdButton->setChecked (true);
      showNodeIdSlot ();
      m_gridButton->setChecked (true);
      showGridLinesSlot ();
      setMaxSimulationTime (maxTime);
      AnimatorView::getInstance ()->postParse ();
      AnimPropertyBroswer::getInstance ()->postParse ();
      m_currentTime = 0.0;
      m_qLcdNumber->display (0.0);
      m_bottomStatusLabel->setText ("[" + scenario + "] t=0.0s | stream=" + QString::number (m_livePort));
      AnimatorScene::getInstance ()->update ();
    }
  else if (type == "tick" || type == "node")
    {
      double t = obj.value ("t").toDouble (m_currentTime);
      m_currentTime = t;
      m_qLcdNumber->display (t);
      {
        QSignalBlocker blocker (m_simulationTimeSlider);
        m_simulationTimeSlider->setValue (static_cast<int> (t));
      }

      if (type == "tick")
        {
          clearLiveOverlayItems ();
          AnimatorScene::getInstance ()->purgeWirelessPackets ();
        }

      AnimNodeMgr * mgr = AnimNodeMgr::getInstance ();
      QJsonArray nodes = obj.value ("nodes").toArray ();
      for (int i = 0; i < nodes.size (); ++i)
        {
          QJsonObject n = nodes[i].toObject ();
          uint32_t id = static_cast<uint32_t> (n.value ("id").toInt (-1));
          AnimNode * node = mgr->getNode (id);
          if (!node)
            continue;

          if (n.contains ("x") && n.contains ("y"))
            {
              double x = n.value ("x").toDouble (node->getX ());
              double y = n.value ("y").toDouble (node->getY ());
              setNodePos (node, x, y);
              if (type == "tick")
                {
                  mgr->addAPosition (id, t, QPointF (x, y));
                }
            }
          if (n.contains ("size"))
            {
              setNodeSize (node, n.value ("size").toDouble (2.4));
            }
          if (n.contains ("r") && n.contains ("g") && n.contains ("b"))
            {
              node->setColor (static_cast<uint8_t> (n.value ("r").toInt (0)),
                              static_cast<uint8_t> (n.value ("g").toInt (0)),
                              static_cast<uint8_t> (n.value ("b").toInt (0)));
            }
          if (n.contains ("descr"))
            {
              node->setNodeDescription (n.value ("descr").toString ());
              node->getDescription ()->setPos (node->sceneBoundingRect ().bottomRight ());
            }
          if (m_liveCountersReady)
            {
              if (n.contains ("rx"))
                mgr->updateNodeCounter (id, m_liveCounterRxId, n.value ("rx").toDouble ());
              if (n.contains ("drop"))
                mgr->updateNodeCounter (id, m_liveCounterDropId, n.value ("drop").toDouble ());
              if (n.contains ("p"))
                mgr->updateNodeCounter (id, m_liveCounterProbId, n.value ("p").toDouble ());
              if (n.contains ("energy"))
                mgr->updateNodeCounter (id, m_liveCounterEnergyId, n.value ("energy").toDouble ());
            }
        }

      if (type == "tick" && obj.contains ("beams"))
        {
          AnimatorScene * scene = AnimatorScene::getInstance ();
          QJsonArray beams = obj.value ("beams").toArray ();
          for (int i = 0; i < beams.size (); ++i)
            {
              QJsonObject bm = beams[i].toObject ();
              uint32_t fromId = static_cast<uint32_t> (bm.value ("from").toInt (0));
              uint32_t toId = static_cast<uint32_t> (bm.value ("to").toInt (0));
              AnimNode * fromNode = mgr->getNode (fromId);
              AnimNode * toNode = mgr->getNode (toId);
              if (!fromNode || !toNode)
                continue;

              int r = bm.value ("r").toInt (0);
              int g = bm.value ("g").toInt (150);
              int b = bm.value ("b").toInt (255);
              double width = bm.value ("width").toDouble (1.5);
              double circleR = bm.value ("circle_r").toDouble (0.0);

              QPointF pFrom = fromNode->sceneBoundingRect ().center ();
              QPointF pTo = toNode->sceneBoundingRect ().center ();
              QPen pen (QColor (r, g, b, 210));
              pen.setWidthF (width);
              pen.setCosmetic (true);
              QGraphicsLineItem * lineItem = scene->addLine (QLineF (pFrom, pTo), pen);
              lineItem->setZValue (-1);
              m_liveBeamItems.push_back (lineItem);

              if (circleR > 0.0)
                {
                  scene->addWirelessCircle (QRectF (pFrom.x () - circleR,
                                                    pFrom.y () - circleR,
                                                    2.0 * circleR,
                                                    2.0 * circleR));
                }
            }
        }

      QString status = obj.value ("status").toString ();
      if (!status.isEmpty ())
        {
          m_bottomStatusLabel->setText (status);
        }
      if (m_showPropertiesButton->isChecked ())
        {
          AnimPropertyBroswer::getInstance ()->refresh ();
        }
      AnimatorScene::getInstance ()->update ();
    }
  else if (type == "done")
    {
      double t = obj.value ("t").toDouble (m_currentTime);
      m_currentTime = t;
      m_qLcdNumber->display (t);
      clearLiveOverlayItems ();
      AnimatorScene::getInstance ()->purgeWirelessPackets ();
      QString status = obj.value ("status").toString ();
      if (!status.isEmpty ())
        {
          m_bottomStatusLabel->setText (status);
        }
      AnimatorScene::getInstance ()->update ();
    }
}



} // namespace netanim

