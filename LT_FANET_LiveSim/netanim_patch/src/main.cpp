/* -*- Mode:C++; c-file-style:"gnu"; indent-tabs-mode:nil; -*- */
/*
 * SPDX-License-Identifier: GPL-2.0-only
 *
 * Author: John Abraham <john.abraham.in@gmail.com>
 */

#include "netanim.h"
#include "animatormode.h"

int main (int argc, char *argv[])
{
  ns3::LogComponentEnable ("AnimatorScene", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("AnimatorView", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("AnimNode", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("AnimPacket", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("AnimatorMode", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("ResizeableItem", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("Animxmlparser", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("AnimPropertyBroswer", ns3::LOG_LEVEL_ALL);
  //ns3::LogComponentEnable ("PacketsScene", ns3::LOG_LEVEL_ALL);
  //ns3::LogComponentEnable ("PacketsView", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("GraphPacket", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("CounterTablesScene", ns3::LOG_LEVEL_ALL);
  ns3::LogComponentEnable ("PacketsMode", ns3::LOG_LEVEL_ALL);
  //ns3::LogComponentEnable ("PacketsScene", ns3::LOG_LEVEL_ALL);


  QApplication app (argc, argv);
  app.setApplicationName ("NetAnim");
  app.setWindowIcon (QIcon (":/resources/netanim-logo.png"));
  QString initialTrace;
  bool autoPlay = false;
  uint16_t livePort = 0;
  for (int i = 1; i < argc; ++i)
    {
      QString arg = QString::fromLocal8Bit (argv[i]);
      if (arg == "--play")
        {
          autoPlay = true;
        }
      else if (arg == "--live-port" && i + 1 < argc)
        {
          livePort = static_cast<uint16_t> (QString::fromLocal8Bit (argv[++i]).toUInt ());
        }
      else if (arg.startsWith ("--live-port="))
        {
          livePort = static_cast<uint16_t> (arg.mid (12).toUInt ());
        }
      else if (!arg.startsWith ("-") && initialTrace.isEmpty ())
        {
          initialTrace = arg;
        }
    }

  netanim::NetAnim netAnim;
  if (livePort > 0)
    {
      QTimer::singleShot (50, [livePort]() {
        netanim::AnimatorMode::getInstance ()->startLiveServer (livePort);
      });
    }
  else if (!initialTrace.isEmpty ())
    {
      QTimer::singleShot (100, [initialTrace, autoPlay]() {
        netanim::AnimatorMode::getInstance ()->loadTraceFile (initialTrace, autoPlay);
      });
    }
  return app.exec ();


}
